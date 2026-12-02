//! Resolution of `@secrets` encrypted env files into run-state environment
//! variables and mask values.
//!
//! Decryption happens once, before the first step runs. Shared (non-`{host}`)
//! entries are injected into the run-state env (the same layer as `@export`,
//! so an explicit `@env KEY=value` still wins on conflicts). Entries whose
//! path contains the `{host}` placeholder expand to one encrypted file per
//! targeted `@server` alias; each host receives only its own values, and a
//! targeted host whose file is missing fails the run (fail closed). Every
//! decrypted value is registered for masking in previews, traces, and
//! `--log-file`.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

use eyre::{Context as _, Result, eyre};
use shellflow_core::{RunState, SecretEntry};
use shellflow_secrets::{
    Identity,
    crypto::decrypt_string_with,
    env::parse_env_file,
    identity::{effective_identity_path, expand_home, load_x25519_identities},
};
use zeroize::Zeroize;

/// The space-separated list of keys exported after resolving `@secrets`.
pub(crate) const SECRET_KEYS_VAR: &str = "LT_SECRET_KEYS";

/// One `@secrets` declaration's values, applying from `from_step` onward.
///
/// The layer holds only the pairs that declaration added or replaced; the
/// executor merges every layer whose `from_step` is at or before the step it
/// is about to run. That is what keeps a local build step written above
/// `@secrets` from seeing production credentials.
struct SecretLayer {
    from_step: usize,
    shared: Vec<(String, String)>,
    shared_keys: Vec<String>,
    per_host: HashMap<String, Vec<(String, String)>>,
}

/// Resolved secrets: per-declaration layers, and every value to mask.
///
/// Masks are global on purpose: a value that appears in an earlier step's
/// output must still be redacted, even though the value is not injected into
/// that step's environment.
pub(crate) struct ResolvedSecrets {
    layers: Vec<SecretLayer>,
    masks: Vec<String>,
    /// Below-threshold `(key, value)` pairs, redacted by the narrow rules.
    shorts: Vec<(String, String)>,
}

impl Drop for ResolvedSecrets {
    /// Scrub the resolved values when the run ends.
    ///
    /// The values are also cloned into the run-state env map, the mask
    /// registry, and the child process environment — those copies are not
    /// covered by this, and the residual is documented in SKILL.md.
    fn drop(&mut self) {
        for layer in &mut self.layers {
            for (_, value) in &mut layer.shared {
                value.zeroize();
            }
            for pairs in layer.per_host.values_mut() {
                for (_, value) in pairs {
                    value.zeroize();
                }
            }
        }
        for value in &mut self.masks {
            value.zeroize();
        }
        for (_, value) in &mut self.shorts {
            value.zeroize();
        }
    }
}

impl ResolvedSecrets {
    /// Empty result for playbooks with no `@secrets` directive.
    ///
    /// No `LT_SECRET_KEYS` var is injected: `credstore-install` treats
    /// set-but-empty as "explicit no credentials, clear the store", so
    /// exporting an empty list here would let a secrets-less playbook wipe a
    /// service store. Absent var fails closed instead (no wipe).
    pub(crate) const fn empty() -> Self {
        Self { layers: Vec::new(), masks: Vec::new(), shorts: Vec::new() }
    }

    /// Whether any entry used the `{host}` placeholder (needs a single
    /// `--local` target to resolve unambiguously).
    pub(crate) fn has_per_host(&self) -> bool {
        self.layers.iter().any(|layer| !layer.per_host.is_empty())
    }

    /// Whether this host's step carries secret values (shared pairs apply to
    /// every host; `{host}` pairs only to their own).
    #[cfg_attr(
        not(feature = "muxy"),
        expect(dead_code, reason = "the ssh-only build never classifies steps by secret presence")
    )]
    pub(crate) fn has_for_host(&self, alias: &str, step_no: usize) -> bool {
        self.layers
            .iter()
            .filter(|layer| layer.from_step <= step_no)
            .any(|layer| !layer.shared.is_empty() || layer.per_host.contains_key(alias))
    }

    /// The shared `(key, value)` pairs in effect for `step_no`.
    ///
    /// Later declarations win on a duplicate key, and `LT_SECRET_KEYS` is the
    /// union of every shared key seen so far.
    #[cfg(test)]
    pub(crate) fn shared_env(&self, step_no: usize) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        for layer in self.layers.iter().filter(|layer| layer.from_step <= step_no) {
            for (key, value) in &layer.shared {
                out.retain(|(existing, _)| existing != key);
                out.push((key.clone(), value.clone()));
            }
            for key in &layer.shared_keys {
                if !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
        }
        if !keys.is_empty() {
            out.retain(|(key, _)| key != SECRET_KEYS_VAR);
            out.push((SECRET_KEYS_VAR.to_string(), keys.join(" ")));
        }
        out
    }

    /// Insert the shared pairs for every layer that becomes active at or
    /// before `step_no` and has not been applied yet.
    ///
    /// A layer is applied **once**, when the run reaches the first step at or
    /// after its declaration. Re-applying the same values on every later step
    /// would overwrite an `@export` captured after the secret was first
    /// injected. `applied` is the number of layers already consumed.
    pub(crate) fn apply_new_layers(
        &self,
        state: &mut RunState,
        step_no: usize,
        applied: &mut usize,
    ) {
        let start = *applied;
        while *applied < self.layers.len() && self.layers[*applied].from_step <= step_no {
            let layer = &self.layers[*applied];
            for (key, value) in &layer.shared {
                state.vars.insert(key.clone(), value.clone());
            }
            *applied += 1;
        }
        if *applied == start {
            return;
        }
        let mut keys: Vec<String> = Vec::new();
        for layer in &self.layers[..*applied] {
            for key in &layer.shared_keys {
                if !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
        }
        if !keys.is_empty() {
            state.vars.insert(SECRET_KEYS_VAR.to_string(), keys.join(" "));
        }
    }

    /// Layer this host's `{host}` pairs onto `env` (a later value wins on a
    /// duplicate key), and extend `LT_SECRET_KEYS` with this host's keys.
    /// # Plaintext lifetime
    ///
    /// The `clone` below is one of the documented escapes from the zeroizing
    /// set: the value lands in the step's environment map, which lives for the
    /// whole run and is not scrubbed (design §9 accepts the same exposure for
    /// the child environment and the mask registry). Do not add another copy
    /// without saying why in the same place.
    pub(crate) fn overlay(&self, env: &mut Vec<(String, String)>, alias: &str, step_no: usize) {
        let mut host_keys: Vec<String> = Vec::new();
        for layer in self.layers.iter().filter(|layer| layer.from_step <= step_no) {
            let Some(pairs) = layer.per_host.get(alias) else {
                continue;
            };
            for (k, v) in pairs {
                if let Some(slot) = env.iter_mut().find(|(ek, _)| ek == k) {
                    slot.1.clone_from(v);
                } else {
                    env.push((k.clone(), v.clone()));
                }
                if !host_keys.contains(k) {
                    host_keys.push(k.clone());
                }
            }
        }
        if host_keys.is_empty() {
            return;
        }

        // Merge host keys into the exported LT_SECRET_KEYS list.
        let mut all: Vec<String> = env
            .iter()
            .find(|(k, _)| k == SECRET_KEYS_VAR)
            .map_or_default(|(_, v)| v.split_whitespace().map(String::from).collect());
        for k in &host_keys {
            if !all.contains(k) {
                all.push(k.clone());
            }
        }
        let joined = all.join(" ");
        if let Some(slot) = env.iter_mut().find(|(k, _)| k == SECRET_KEYS_VAR) {
            slot.1 = joined;
        } else {
            env.push((SECRET_KEYS_VAR.to_string(), joined));
        }
    }

    pub(crate) fn masks(&self) -> &[String] {
        &self.masks
    }

    /// Below-threshold `(key, value)` pairs for narrow redaction.
    pub(crate) fn shorts(&self) -> &[(String, String)] {
        &self.shorts
    }
}

/// Resolve every `@secrets` entry into shared pairs, per-host pairs, and a
/// list of values to mask.
///
/// `from_steps` is parallel to `entries`: it holds the 1-based number of the
/// first plan step each entry applies to. Keeping that index beside the public
/// `SecretEntry` avoids adding a field to a published struct.
///
/// `host_aliases` are the host aliases the selected steps actually target
/// (after `--target` restriction); a `{host}` entry expands against exactly
/// this set, so a host no selected step touches never requires a file.
///
/// Identity precedence is *most specific wins*: the `--identity` attached to
/// the `@secrets` line, then the run-wide `--identity` flag, then
/// `$SHELLFLOW_AGE_IDENTITY`, then `~/.config/age/keys.txt`. Identities are
/// loaded lazily and cached, so a playbook whose every file carries its own
/// identity never touches the default path, and a repeated path is read once.
///
/// # Errors
///
/// Returns an error when the resolved identity for an entry is missing or
/// invalid, a file cannot be read/decrypted (including a targeted host whose
/// `{host}` file is absent), or an env file is malformed.
pub(crate) fn resolve_secrets(
    entries: &[SecretEntry],
    from_steps: &[usize],
    host_aliases: &[String],
    identity: Option<&Path>,
    mask_min_len: usize,
) -> Result<ResolvedSecrets> {
    if entries.len() != from_steps.len() {
        return Err(eyre!(
            "internal: {} `@secrets` entries but {} step offsets",
            entries.len(),
            from_steps.len()
        ));
    }
    let mut cache: HashMap<PathBuf, Vec<Identity>> = HashMap::new();
    let mut layers: Vec<SecretLayer> = Vec::new();
    let mut masks: Vec<String> = Vec::new();
    let mut shorts: Vec<(String, String)> = Vec::new();

    for (entry, from_step) in entries.iter().zip(from_steps.iter().copied()) {
        // Per-entry `--identity` also expands `~/` (same as the run-wide
        // flag); previously it used `PathBuf::from` directly, so
        // `@secrets x.age --identity ~/keys.txt` read a literal `~` path.
        let id_path = match entry.identity.as_deref() {
            Some(explicit) => expand_home(Path::new(explicit)).map_err(|err| eyre!("{err}"))?,
            None => effective_identity_path(identity).map_err(|err| eyre!("{err}"))?,
        };
        if !cache.contains_key(&id_path) {
            let loaded = load_x25519_identities(&id_path)
                .map_err(|err| eyre!("{err} (identity: {})", id_path.display()))?;
            cache.insert(id_path.clone(), loaded);
        }
        let identity = cache.get(&id_path).ok_or_else(|| {
            eyre!("failed to load identity {} (identity: {})", id_path.display(), id_path.display())
        })?;

        // Declarations that name the same next step are one layer; the later
        // file still wins because the pairs are applied in order.
        if layers.last().is_none_or(|layer| layer.from_step != from_step) {
            layers.push(SecretLayer {
                from_step,
                shared: Vec::new(),
                shared_keys: Vec::new(),
                per_host: HashMap::new(),
            });
        }
        let layer = layers.last_mut().ok_or_else(|| eyre!("internal: secret layer vanished"))?;

        if entry.file.contains("{host}") {
            // Per-host: one file per targeted alias; a missing file is a
            // hard error (fail closed) rather than a guessed placeholder.
            for alias in host_aliases {
                let path = entry.file.replace("{host}", alias);
                let pairs = decrypt_file(&path, identity, &mut masks, &mut shorts, mask_min_len)?;
                let host = layer.per_host.entry(alias.clone()).or_default();
                for (key, value) in pairs {
                    host.retain(|(existing, _)| existing != &key);
                    host.push((key, value));
                }
            }
        } else {
            let pairs = decrypt_file(&entry.file, identity, &mut masks, &mut shorts, mask_min_len)?;
            for (key, value) in pairs {
                if !layer.shared_keys.contains(&key) {
                    layer.shared_keys.push(key.clone());
                }
                // Later files override earlier ones (last `@secrets` wins),
                // and the key list stays deduplicated.
                layer.shared.retain(|(existing, _)| existing != &key);
                layer.shared.push((key, value));
            }
        }
    }

    // `LT_SECRET_KEYS` is exported only when there *are* shared keys.
    // `cred-env credstore-install` treats a set-but-empty list as "this
    // service has no credentials" and clears the store — so exporting an
    // empty list would let a per-host-only playbook destroy the credential
    // store of the target it is deploying to. An absent variable fails
    // closed instead. `apply_new_layers` adds the variable from `shared_keys`;
    // the per-host keys are added by `ResolvedSecrets::overlay`, which the
    // executor calls for the host it is about to talk to.
    Ok(ResolvedSecrets { layers, masks, shorts })
}

/// Read, decrypt, and parse one age-encrypted env file, registering any value
/// at or above `mask_min_len` for masking and any shorter one for narrow
/// redaction.
fn decrypt_file(
    path: &str,
    identities: &[Identity],
    masks: &mut Vec<String>,
    shorts: &mut Vec<(String, String)>,
    mask_min_len: usize,
) -> Result<Vec<(String, String)>> {
    let cipher =
        fs::read(path).wrap_err_with(|| format!("failed to read secrets file `{path}`"))?;
    let plain = decrypt_string_with(&cipher, identities)
        .wrap_err_with(|| format!("failed to decrypt `{path}`"))?;
    let pairs = parse_env_file(&plain).wrap_err_with(|| format!("malformed env file `{path}`"))?;
    if pairs.is_empty() {
        return Err(eyre!("malformed env file `{path}`: no credentials"));
    }
    let mut out = Vec::new();
    for (key, value) in pairs {
        // De-duplicate masks so repeated values are not redundantly replaced;
        // the masker also sorts longest-first to avoid prefix leakage.
        if value.len() >= mask_min_len && !masks.contains(&value) {
            masks.push(value.clone());
        } else if !value.is_empty() {
            // A value below the threshold is still a secret: a global
            // substring replace would shred unrelated output, so it is
            // registered for token/key-anchored redaction instead of being
            // silently exempted. Last-wins, like the env map: a repeated
            // short key must redact the live value, not a stale one.
            shorts.retain(|(k, _)| k != &key);
            shorts.push((key.clone(), value.clone()));
        }
        out.retain(|(existing, _)| existing != &key);
        out.push((key, value));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use shellflow_core::SecretEntry;
    use shellflow_secrets::{Identity, crypto::encrypt_bytes, identity::generate_identity};

    use super::{SECRET_KEYS_VAR, resolve_secrets};

    type TestResult<T> = std::result::Result<T, String>;

    /// Generate an identity at `<dir>/<name>.key`.
    fn new_identity(dir: &std::path::Path, name: &str) -> TestResult<Identity> {
        generate_identity(&dir.join(format!("{name}.key"))).map_err(|err| err.to_string())
    }

    /// Write an age-encrypted env file for `identity` and return its path.
    fn write_secrets(
        dir: &std::path::Path,
        name: &str,
        identity: &Identity,
        plain: &str,
    ) -> TestResult<std::path::PathBuf> {
        let recipient = shellflow_secrets::identity::public_recipient(identity);
        let cipher =
            encrypt_bytes(plain.as_bytes(), &[recipient]).map_err(|err| err.to_string())?;
        let path = dir.join(format!("{name}.age"));
        std::fs::write(&path, cipher).map_err(|err| err.to_string())?;
        Ok(path)
    }

    /// A sealed env file plus its own dedicated identity.
    fn fixture(
        dir: &std::path::Path,
        name: &str,
        plain: &str,
    ) -> TestResult<(std::path::PathBuf, std::path::PathBuf)> {
        let identity_path = dir.join(format!("{name}.key"));
        let identity = generate_identity(&identity_path).map_err(|err| err.to_string())?;
        let file = write_secrets(dir, name, &identity, plain)?;
        Ok((file, identity_path))
    }

    fn entry(file: &std::path::Path, identity: Option<&std::path::Path>) -> SecretEntry {
        SecretEntry {
            file: file.display().to_string(),
            identity: identity.map(|path| path.display().to_string()),
        }
    }

    fn value_of<'a>(env: &'a [(String, String)], key: &str) -> &'a str {
        env.iter().find(|(name, _)| name == key).map_or("", |(_, value)| value.as_str())
    }

    #[test]
    fn masked_values_are_registered() -> TestResult<()> {
        let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
        let (file, identity) = fixture(dir.path(), "masked", "SECRET=supersecret_value\n")?;
        let entries = vec![entry(&file, None)];

        let resolved = resolve_secrets(&entries, &[0], &[], Some(&identity), 6)
            .map_err(|err| format!("{err:#}"))?;
        assert!(resolved.masks().iter().any(|mask| mask.as_str() == "supersecret_value"));
        assert_eq!(value_of(&resolved.shared_env(0), "SECRET"), "supersecret_value");
        Ok(())
    }

    #[test]
    fn an_entry_applies_only_from_its_declared_step() -> TestResult<()> {
        // `@secrets` injects into subsequent blocks. A local build step above
        // the declaration must not receive the production credential.
        let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
        let (file, identity) = fixture(dir.path(), "later", "SECRET=supersecret_value\n")?;
        let entries = vec![entry(&file, None)];

        let resolved = resolve_secrets(&entries, &[1], &[], Some(&identity), 6)
            .map_err(|err| format!("{err:#}"))?;
        assert!(
            resolved.shared_env(0).is_empty(),
            "a step declared before `@secrets` must not see the secret"
        );
        assert_eq!(value_of(&resolved.shared_env(1), "SECRET"), "supersecret_value");

        // The run-state insertion follows the same boundary, and happens once.
        let mut state = shellflow_core::RunState::default();
        let mut applied = 0;
        resolved.apply_new_layers(&mut state, 0, &mut applied);
        assert!(!state.vars.contains_key("SECRET"));
        resolved.apply_new_layers(&mut state, 1, &mut applied);
        assert_eq!(state.vars.get("SECRET").map(String::as_str), Some("supersecret_value"));
        // An `@export` after the secret must not be overwritten on a later step.
        state.vars.insert("SECRET".to_string(), "exported-override".to_string());
        resolved.apply_new_layers(&mut state, 2, &mut applied);
        assert_eq!(state.vars.get("SECRET").map(String::as_str), Some("exported-override"));
        Ok(())
    }

    #[test]
    fn later_file_wins_and_key_list_is_deduplicated() -> TestResult<()> {
        let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
        let identity = new_identity(dir.path(), "shared")?;
        let first = write_secrets(dir.path(), "a", &identity, "A=one\nB=keep\n")?;
        let second = write_secrets(dir.path(), "b", &identity, "A=two\n")?;
        let entries = vec![entry(&first, None), entry(&second, None)];

        let shared_identity = dir.path().join("shared.key");
        let resolved = resolve_secrets(&entries, &[0, 0], &[], Some(&shared_identity), 6)
            .map_err(|err| format!("{err:#}"))?;
        let env = resolved.shared_env(0);
        assert_eq!(value_of(&env, "A"), "two", "later file must win");
        assert_eq!(value_of(&env, "B"), "keep");
        assert_eq!(value_of(&env, SECRET_KEYS_VAR), "A B", "key list must be deduplicated");
        Ok(())
    }

    /// A playbook whose secrets are all per-host must not export an *empty*
    /// `LT_SECRET_KEYS`.
    ///
    /// `cred-env credstore-install` treats a set-but-empty list as "this
    /// service has no credentials" and clears the credential store — so an
    /// empty export would let a per-host playbook destroy the store of the
    /// target it is deploying to. An absent variable fails closed instead.
    #[test]
    fn a_per_host_only_playbook_exports_no_key_list() -> TestResult<()> {
        let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
        let identity_path = dir.path().join("perhost.key");
        let identity = generate_identity(&identity_path).map_err(|err| err.to_string())?;
        write_secrets(dir.path(), "web1", &identity, "TOKEN=perhostvalue\n")?;
        let entries = vec![SecretEntry {
            file: dir.path().join("{host}.age").display().to_string(),
            identity: None,
        }];

        let resolved =
            resolve_secrets(&entries, &[0], &["web1".to_string()], Some(&identity_path), 6)
                .map_err(|err| format!("{err:#}"))?;
        assert!(
            !resolved.shared_env(0).iter().any(|(key, _)| key == SECRET_KEYS_VAR),
            "a per-host-only playbook must not export a key list"
        );
        // The per-host value is still delivered to its host.
        let mut overlay = Vec::new();
        resolved.overlay(&mut overlay, "web1", 0);
        assert_eq!(value_of(&overlay, "TOKEN"), "perhostvalue");
        Ok(())
    }

    #[test]
    fn short_values_below_the_threshold_are_not_masked() -> TestResult<()> {
        let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
        let (file, identity) = fixture(dir.path(), "short", "S=abc\n")?;
        let entries = vec![entry(&file, None)];

        let resolved = resolve_secrets(&entries, &[0], &[], Some(&identity), 6)
            .map_err(|err| format!("{err:#}"))?;
        assert!(resolved.masks().is_empty(), "a 3-char value must not be masked at threshold 6");

        let resolved = resolve_secrets(&entries, &[0], &[], Some(&identity), 3)
            .map_err(|err| format!("{err:#}"))?;
        assert_eq!(resolved.masks(), &["abc".to_string()]);
        Ok(())
    }

    #[test]
    fn unresolvable_identity_is_a_hard_error() -> TestResult<()> {
        let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
        let (file, _) = fixture(dir.path(), "x", "A=1\n")?;
        let entries = vec![entry(&file, None)];
        let absent = std::path::Path::new("/nonexistent/shellflow-key");

        let Err(err) = resolve_secrets(&entries, &[0], &[], Some(absent), 6) else {
            return Err("a missing identity must fail the run, not silently skip".to_string());
        };
        let rendered = format!("{err:#}");
        assert!(rendered.contains("/nonexistent/shellflow-key"), "unexpected error: {rendered}");
        Ok(())
    }

    #[test]
    fn per_host_entries_expand_and_layer() -> TestResult<()> {
        let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
        let identity_path = dir.path().join("common.key");
        let identity = generate_identity(&identity_path).map_err(|err| err.to_string())?;
        let common = write_secrets(dir.path(), "common", &identity, "SHARED=shared-value\n")?;
        let _api = write_secrets(dir.path(), "api", &identity, "API_KEY=api-value\n")?;
        let _web1 = write_secrets(dir.path(), "web1", &identity, "API_KEY=web1-value\n")?;

        // Build per-host entries via the {host} placeholder.
        let common_entry = entry(&common, None);
        let host_entry = SecretEntry {
            file: dir.path().join("{host}.age").display().to_string(),
            identity: None,
        };
        let entries = vec![common_entry, host_entry];
        let aliases = vec!["api".to_string(), "web1".to_string()];

        let resolved = resolve_secrets(&entries, &[0, 0], &aliases, Some(&identity_path), 6)
            .map_err(|err| format!("{err:#}"))?;
        assert!(resolved.has_per_host());

        // Shared env carries only the shared key.
        let env = resolved.shared_env(0);
        assert_eq!(value_of(&env, "SHARED"), "shared-value");
        assert!(value_of(&env, "API_KEY").is_empty());

        // api's payload gets api's value; web1 never sees it.
        let mut api_env = env.clone();
        resolved.overlay(&mut api_env, "api", 0);
        assert_eq!(value_of(&api_env, "API_KEY"), "api-value");
        assert_eq!(value_of(&api_env, SECRET_KEYS_VAR), "SHARED API_KEY");

        let mut web1_env = env;
        resolved.overlay(&mut web1_env, "web1", 0);
        assert_eq!(value_of(&web1_env, "API_KEY"), "web1-value");
        assert!(!web1_env.iter().any(|(k, v)| k == "API_KEY" && v == "api-value"));
        Ok(())
    }

    #[test]
    fn missing_per_host_file_fails_closed() -> TestResult<()> {
        let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
        let (api, identity) = fixture(dir.path(), "api", "API_KEY=api-value\n")?;
        let _ = api;
        let host_entry = SecretEntry {
            file: dir.path().join("{host}.age").display().to_string(),
            identity: None,
        };
        let entries = vec![host_entry];
        // web1.env.age does not exist -> must error.
        let aliases = vec!["api".to_string(), "web1".to_string()];

        assert!(
            resolve_secrets(&entries, &[0], &aliases, Some(&identity), 6).is_err(),
            "a targeted host without its file must fail closed"
        );
        Ok(())
    }
}

#[cfg(test)]
mod lt_secret_keys_tests {
    use super::{ResolvedSecrets, SECRET_KEYS_VAR};

    /// A per-host-only playbook must not export an *empty* `LT_SECRET_KEYS`.
    ///
    /// `cred-env credstore-install` treats a set-but-empty list as "this
    /// service has no credentials" and clears the credential store — so an
    /// empty export would let a per-host playbook destroy the store of the
    /// target it is deploying to. An absent variable fails closed instead.
    #[test]
    fn an_empty_key_list_is_not_exported() {
        let resolved =
            ResolvedSecrets { layers: Vec::new(), masks: Vec::new(), shorts: Vec::new() };
        assert!(
            !resolved.shared_env(0).iter().any(|(key, _)| key == SECRET_KEYS_VAR),
            "an empty key list must not be exported"
        );
    }

    /// The no-secrets case must not export the variable either.
    #[test]
    fn the_empty_resolution_exports_no_key_list() {
        let resolved = ResolvedSecrets::empty();
        assert!(
            !resolved.shared_env(0).iter().any(|(key, _)| key == SECRET_KEYS_VAR),
            "the empty resolution must not export a key list"
        );
    }
}
