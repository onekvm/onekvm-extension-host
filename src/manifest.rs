use std::fs;
use std::path::{Path, PathBuf};

pub const CONTINUOUS_WRITE: &str = "storage-continuous-write";
pub const TRANSACTION_WRITE: &str = "storage-transaction-write";
pub const GRACEFUL_STOP_PACKAGE: &str = "onekvm-extension-graceful-stop";
pub const MAX_STOP_TIMEOUT: u64 = 25;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::paths;

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
#[allow(dead_code)]
pub struct Manifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileged_runtime: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub manifest_version: i32,
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub i18n: std::collections::BTreeMap<String, Translation>,
    pub version: String,
    #[serde(default)]
    pub api_version: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub architecture: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub author: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub homepage: String,
    #[serde(default)]
    pub entrypoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_identity: Option<crate::runtime_identity::Declaration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_image: Option<RuntimeImage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_activation: Option<SocketActivation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kernel_modules: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_points: Vec<ExtensionPoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contributions: Vec<Contribution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video: Option<ManifestVideo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_variants: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_compatibility: Vec<DeviceCompatibility>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub memory_budget: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub activation_conflicts: Vec<ActivationConflict>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ManifestService>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<PageIcon>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<ExtensionPage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolbar: Option<ExtensionToolbar>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<ExtensionShell>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<ExtensionConsole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolbox: Option<ExtensionToolbox>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<ExtensionRoute>,
    #[serde(default)]
    pub lifecycle: LifecycleHooks,
    pub controller: Option<ControllerSpec>,
    #[serde(default, deserialize_with = "deserialize_stop_timeout", skip_serializing_if = "Option::is_none")]
    pub stop_timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Methods::is_empty")]
    pub methods: Methods,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub settings_reload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_output: Option<SettingsOutput>,
    #[serde(default)]
    pub settings_schema: SettingsSchema,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_fields: Vec<String>,
    #[serde(default)]
    pub resource_limits: ResourceLimits,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directories: Vec<ManifestDirectory>,
    #[serde(default)]
    pub healthcheck: Healthcheck,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_provider: Option<AuthProvider>,
}

impl Manifest {
    pub fn is_data_only(&self) -> bool {
        self.kind == "service"
            && self.entrypoint.is_empty()
            && !self.contributions.is_empty()
            && self.contributions.iter().all(|item| item.method.is_empty())
            && self.methods.is_empty()
            && self.controller.is_none()
            && self.runtime_image.is_none()
            && self.runtime_identity.is_none()
            && self.socket_activation.is_none()
            && self.services.is_empty()
            && self.kernel_modules.is_empty()
            && self.permissions.is_empty()
            && self.capabilities.is_empty()
            && self.lifecycle.enable.is_empty()
            && self.lifecycle.disable.is_empty()
            && self.healthcheck.type_name.is_empty()
            && self.settings_reload.is_empty()
            && self.settings_output.is_none()
            && self.directories.is_empty()
            && self.routes.is_empty()
            && self.video.is_none()
            && self.auth_provider.is_none()
            && self.page.is_none()
            && self.toolbar.is_none()
            && self.shell.is_none()
            && self.console.is_none()
            && self.toolbox.is_none()
    }

    pub fn is_environment(&self) -> bool {
        self.kind == "environment"
    }

    pub fn transaction_write(&self) -> bool {
        self.permissions.iter().any(|permission| permission == TRANSACTION_WRITE)
    }

    pub fn continuous_write(&self) -> bool {
        self.permissions.iter().any(|permission| permission == CONTINUOUS_WRITE)
    }
}

fn deserialize_stop_timeout<'de, D>(input: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    u64::deserialize(input).map(Some)
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SettingsOutput {
    Runtime,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeImage {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct ExtensionPoint {
    pub id: String,
    pub version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct Contribution {
    pub point: String,
    pub id: String,
    pub version: u32,
    #[serde(default)]
    pub data: Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct AuthProvider {
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cancel_method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub login: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub enroll: String,
}

fn is_zero_i32(value: &i32) -> bool {
    *value == 0
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct Translation {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct ManifestVideo {
    #[serde(default)]
    pub settings: String,
    #[serde(default)]
    pub mode_select: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct ManifestService {
    pub id: String,
    #[serde(default)]
    pub i18n: std::collections::BTreeMap<String, Translation>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct SocketActivation {
    pub address_setting: String,
    pub port_setting: String,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct PageIcon {
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct ExtensionPage {
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub renderer: String,
    pub entrypoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<PageIcon>,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct ExtensionToolbar {
    pub entrypoint: String,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct ExtensionShell {
    pub entrypoint: String,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct ExtensionConsole {
    pub entrypoint: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ExtensionToolbox {
    pub items: Vec<ToolboxItem>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ToolboxItem {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub i18n: std::collections::BTreeMap<String, ToolboxTitle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<ToolboxIcon>,
    #[serde(default)]
    pub order: i32,
    pub presentation: String,
    #[serde(
        default = "default_toolbox_layout",
        skip_serializing_if = "toolbox_layout_is_default"
    )]
    pub layout: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<ToolboxSize>,
    pub view: ToolboxView,
}

fn default_toolbox_layout() -> String {
    "padded".into()
}

fn toolbox_layout_is_default(value: &str) -> bool {
    value == "padded"
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ToolboxTitle {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(tag = "source", rename_all = "lowercase", deny_unknown_fields)]
pub enum ToolboxIcon {
    Lucide { name: String },
    Custom { path: String },
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ToolboxSize {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ToolboxView {
    pub renderer: String,
    pub entrypoint: String,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct ExtensionRoute {
    pub path: String,
    pub backend: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub socket: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub port: i32,
    #[serde(default)]
    pub auth: String,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct ManifestDirectory {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    pub path: String,
    pub location: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub writable: bool,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct DeviceCompatibility {
    pub machine: String,
    #[serde(default)]
    pub variants: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct ActivationConflict {
    pub extension: String,
    #[serde(default)]
    pub machines: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct LifecycleHooks {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enable: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disable: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ControllerSpec {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runtime: String,
    pub entrypoint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<String>,
    pub timeout_seconds: u64,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct MethodSpec {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<MethodArgument>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub available_when_disabled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub writes_userdata: bool,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct MethodArgument {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
}

#[derive(Debug, Default, Clone)]
pub struct Methods(pub std::collections::BTreeMap<String, MethodSpec>);

impl Methods {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&MethodSpec> {
        self.0.get(name)
    }

    pub fn values(&self) -> impl Iterator<Item = &MethodSpec> {
        self.0.values()
    }

    pub fn has_commands(&self) -> bool {
        self.0.values().any(|method| !method.command.is_empty())
    }
}

impl<'de> Deserialize<'de> for Methods {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            List(Vec<MethodSpec>),
            Legacy(std::collections::BTreeMap<String, MethodSpec>),
        }

        let mut methods = std::collections::BTreeMap::new();
        match Repr::deserialize(deserializer)? {
            Repr::List(items) => {
                for item in items {
                    if item.name.is_empty() {
                        return Err(serde::de::Error::custom("method name is required"));
                    }
                    let name = item.name.clone();
                    if methods.insert(name.clone(), item).is_some() {
                        return Err(serde::de::Error::custom(format!(
                            "duplicate method {name:?}"
                        )));
                    }
                }
            }
            Repr::Legacy(items) => {
                for (name, mut item) in items {
                    item.name = name.clone();
                    methods.insert(name, item);
                }
            }
        }
        Ok(Self(methods))
    }
}

impl Serialize for Methods {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.0.values().collect::<Vec<_>>().serialize(serializer)
    }
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct SettingsSchema {
    #[serde(default, rename = "type")]
    pub type_name: String,
    #[serde(default, rename = "additionalProperties")]
    pub additional_properties: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    #[serde(default)]
    pub properties: std::collections::BTreeMap<String, SettingProperty>,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct SettingProperty {
    #[serde(rename = "type")]
    pub type_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub i18n: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
    #[serde(default, rename = "enum", skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    #[serde(default, rename = "maxLength", skip_serializing_if = "Option::is_none")]
    pub max_length: Option<usize>,
    #[serde(
        default,
        rename = "readOnly",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled_when: Option<SettingCondition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_when: Option<SettingCondition>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct SettingCondition {
    pub field: String,
    pub equals: Value,
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct ResourceLimits {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub memory_max: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cpu_quota: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub tasks_max: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub limit_nofile: i64,
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
pub struct Healthcheck {
    #[serde(default, rename = "type", skip_serializing_if = "String::is_empty")]
    pub type_name: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub timeout_seconds: u64,
}

pub struct Installed {
    pub manifest: Manifest,
    pub root: PathBuf,
}

pub fn load_installed(id: &str, version: &str) -> Result<Installed, String> {
    load_installed_optional(id, version)?
        .ok_or_else(|| format!("extension {id} version {version:?} is not installed"))
}

/// Only absent payloads are optional. Invalid manifests and access errors must
/// still block recovery rather than silently discarding a usable snapshot.
pub fn load_installed_optional(id: &str, version: &str) -> Result<Option<Installed>, String> {
    load_registered_payload(Path::new(paths::APPS_ROOT), Path::new(crate::package_policy::STATUS), id, version)
}

fn load_registered_payload(apps: &Path, status: &Path, id: &str, version: &str) -> Result<Option<Installed>, String> {
    if !version.is_empty() && !paths::valid_version(version) {
        return Err(format!("invalid extension version {version:?}"));
    }
    if !crate::package_policy::extension_installed_at(status, id)? {
        return Ok(None);
    }
    load_installed_at(apps, id, version)
}

/// Used for teardown and by the prepared A/B update before restoring ownership.
pub(crate) fn load_saved_payload(id: &str, version: &str) -> Result<Option<Installed>, String> {
    load_installed_at(Path::new(paths::APPS_ROOT), id, version)
}

/// Restore a version removed by a system image upgrade. A corrupt or unreadable
/// active manifest must still fail instead of silently selecting another version.
pub fn load_installed_or_latest(id: &str, version: &str) -> Result<Option<Installed>, String> {
    if !crate::package_policy::extension_installed(id)? {
        return Ok(None);
    }
    load_installed_or_latest_at(Path::new(paths::APPS_ROOT), id, version)
}

fn load_installed_or_latest_at(
    apps: &Path,
    id: &str,
    version: &str,
) -> Result<Option<Installed>, String> {
    match load_installed_at(apps, id, version)? {
        Some(installed) => Ok(Some(installed)),
        None if !version.is_empty() => load_installed_at(apps, id, ""),
        None => Ok(None),
    }
}

fn load_installed_at(apps: &Path, id: &str, version: &str) -> Result<Option<Installed>, String> {
    if !paths::valid_id(id) {
        return Err(format!("invalid extension id {id:?}"));
    }
    let version = if version.is_empty() {
        let versions = installed_versions_at(apps, id)?;
        let Some(version) = versions.last().cloned() else {
            return Ok(None);
        };
        version
    } else {
        version.to_owned()
    };
    if !paths::valid_version(&version) {
        return Err(format!("invalid extension version {version:?}"));
    }
    let root = apps.join(id).join(&version);
    load_installation_root(id, &version, root)
}

fn load_installation_root(
    id: &str,
    version: &str,
    root: PathBuf,
) -> Result<Option<Installed>, String> {
    let data = match fs::read(root.join("manifest.json")) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("read manifest {}: {error}", root.display())),
    };
    let manifest = decode_manifest(&data)?;
    if manifest.id != id || manifest.version != version {
        return Err("manifest identity does not match installation path".into());
    }
    Ok(Some(Installed { manifest, root }))
}

pub fn installed_versions(id: &str) -> Result<Vec<String>, String> {
    if !crate::package_policy::extension_installed(id)? {
        return Ok(Vec::new());
    }
    installed_versions_at(Path::new(paths::APPS_ROOT), id)
}

fn installed_versions_at(apps: &Path, id: &str) -> Result<Vec<String>, String> {
    let entries = match fs::read_dir(apps.join(id)) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.to_string()),
    };
    let mut versions = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() && paths::valid_version(&name) {
            match fs::metadata(entry.path().join("manifest.json")) {
                Ok(metadata) if metadata.is_file() => versions.push(name),
                Ok(_) => return Err(format!("invalid manifest path for {id}/{name}")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(format!("inspect manifest for {id}/{name}: {e}")),
            }
        }
    }
    versions.sort();
    Ok(versions)
}

#[cfg(test)]
mod installed_restore_tests {
    use super::*;

    fn install(apps: &Path, version: &str) -> PathBuf {
        let root = apps.join("nanokvm-oled").join(version);
        fs::create_dir_all(&root).unwrap();
        let path = root.join("manifest.json");
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "id": "nanokvm-oled", "version": version, "api_version": 2,
                "name": "OLED", "kind": "service", "entrypoint": "bin/oled"
            }))
            .unwrap(),
        )
        .unwrap();
        path
    }

    #[test]
    fn image_upgrade_recovers_absent_version_but_keeps_an_installed_selection() {
        let apps = std::env::temp_dir().join(format!("onekvm-restore-{}", std::process::id()));
        fs::create_dir_all(&apps).unwrap();
        assert!(load_installed_or_latest_at(&apps, "nanokvm-oled", "0.1.0")
            .unwrap()
            .is_none());
        install(&apps, "1.9.24");
        let recovered = load_installed_or_latest_at(&apps, "nanokvm-oled", "0.1.0")
            .unwrap()
            .unwrap();
        assert_eq!(recovered.manifest.version, "1.9.24");
        assert_eq!(recovered.root, apps.join("nanokvm-oled/1.9.24"));
        install(&apps, "0.1.0");
        assert_eq!(
            load_installed_or_latest_at(&apps, "nanokvm-oled", "0.1.0")
                .unwrap()
                .unwrap()
                .manifest
                .version,
            "0.1.0"
        );
        fs::remove_dir_all(apps).unwrap();
    }

    #[test]
    fn restore_does_not_hide_a_corrupt_or_unreadable_active_manifest() {
        let apps =
            std::env::temp_dir().join(format!("onekvm-restore-invalid-{}", std::process::id()));
        install(&apps, "1.9.24");
        let active = install(&apps, "0.1.0");
        fs::write(&active, b"invalid json").unwrap();
        assert!(load_installed_or_latest_at(&apps, "nanokvm-oled", "0.1.0").is_err());
        fs::remove_file(&active).unwrap();
        fs::create_dir(&active).unwrap();
        assert!(load_installed_or_latest_at(&apps, "nanokvm-oled", "0.1.0").is_err());
        assert!(load_installed_or_latest_at(&apps, "nanokvm-oled", "../invalid").is_err());
        fs::remove_dir_all(apps).unwrap();
    }

    #[test]
    fn shared_payload_requires_active_slot_ownership_for_debug_and_release() {
        let root = std::env::temp_dir().join(format!("onekvm-slot-ownership-{}", std::process::id()));
        let apps = root.join("apps");
        let slot_status = root.join("status");
        let payload = install(&apps, "1.9.24");
        for package_version in ["1.9.24-r0+debug", "1.9.24-r0"] {
            let record = format!("Package: onekvm-extension-nanokvm-oled\nVersion: {package_version}\nArchitecture: all\nStatus: install ok installed\n\n");
            fs::write(&slot_status, &record).unwrap();
            assert!(load_registered_payload(&apps, &slot_status, "nanokvm-oled", "").unwrap().is_some());
            fs::write(&slot_status, "Package: base-files\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n\n").unwrap();
            assert!(load_registered_payload(&apps, &slot_status, "nanokvm-oled", "").unwrap().is_none());
            assert!(payload.exists());
            fs::write(&slot_status, record).unwrap();
            assert!(load_registered_payload(&apps, &slot_status, "nanokvm-oled", "").unwrap().is_some());
        }
        fs::remove_dir_all(root).unwrap();
    }
}

pub fn decode_manifest(data: &[u8]) -> Result<Manifest, String> {
    let mut manifest: Manifest =
        serde_json::from_slice(data).map_err(|e| format!("decode manifest: {e}"))?;
    if let Some(page) = &mut manifest.page {
        if page.renderer.is_empty() {
            page.renderer = "html".into();
        }
    }
    if manifest.api_version == 2 {
        if manifest.i18n.is_empty() && !manifest.name.is_empty() {
            let description = if manifest.description.trim().is_empty() {
                "OneKVM extension".into()
            } else {
                manifest.description.clone()
            };
            manifest.i18n.insert(
                "default".into(),
                Translation {
                    name: manifest.name.clone(),
                    description,
                },
            );
        }
        if let Some(fallback) = manifest.i18n.get("default") {
            manifest.name = fallback.name.clone();
            manifest.description = fallback.description.clone();
        }
    }
    validate_manifest(&manifest)?;
    if manifest.api_version == 1 {
        manifest.name = manifest.id.clone();
        manifest.description = "OneKVM extension".into();
        manifest.kind = "service".into();
        manifest.settings_schema = SettingsSchema {
            type_name: "object".into(),
            ..SettingsSchema::default()
        };
    }
    if manifest.settings_schema.type_name.is_empty() {
        manifest.settings_schema.type_name = "object".into();
    }
    Ok(manifest)
}

pub fn runtime_architecture() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64".into(),
        "aarch64" => "aarch64".into(),
        other => other.into(),
    }
}

fn validate_manifest(value: &Manifest) -> Result<(), String> {
    crate::privileged_runtime::validate_manifest(value)?;
    if !(0..=2).contains(&value.manifest_version) {
        return Err(format!(
            "unsupported manifest version {}",
            value.manifest_version
        ));
    }
    if !paths::valid_id(&value.id) {
        return Err(format!("invalid extension id {:?}", value.id));
    }
    if !paths::valid_version(&value.version) {
        return Err(format!("invalid extension version {:?}", value.version));
    }
    if value.api_version != 1 && value.api_version != 2 {
        return Err(format!(
            "unsupported plugin API version {}",
            value.api_version
        ));
    }
    let storage_permissions = value.permissions.iter()
        .filter(|permission| matches!(permission.as_str(), CONTINUOUS_WRITE | TRANSACTION_WRITE))
        .count();
    if storage_permissions != usize::from(value.manifest_version == 2)
        || storage_permissions != 0 && value.api_version != 2
    {
        return Err("manifest_version 2 and api_version 2 require exactly one storage write permission".into());
    }
    if value.settings_output.is_some() && !value.transaction_write() {
        return Err("runtime settings_output requires storage-transaction-write".into());
    }
    if let Some(seconds) = value.stop_timeout_seconds {
        if value.api_version != 2
            || value.controller.is_none()
            || !(1..=MAX_STOP_TIMEOUT).contains(&seconds)
        {
            return Err(format!("stop_timeout_seconds requires a v2 controller and a timeout from 1 to {MAX_STOP_TIMEOUT} seconds"));
        }
    }
    if !value.author.is_empty() && (value.author.trim() != value.author || value.author.len() > 120)
    {
        return Err(format!("invalid author {:?}", value.author));
    }
    if !value.homepage.is_empty() && !valid_homepage(&value.homepage) {
        return Err(format!("invalid homepage {:?}", value.homepage));
    }
    if !value.memory_budget.is_empty() {
        crate::memory::parse_memory_size(&value.memory_budget)
            .map_err(|_| format!("invalid memory_budget {:?}", value.memory_budget))?;
    }
    let architecture = runtime_architecture();
    if !value.architecture.is_empty() && value.architecture != architecture {
        return Err(format!(
            "manifest architecture {:?} does not match {architecture:?}",
            value.architecture
        ));
    }
    crate::runtime_image::validate_manifest(value)?;
    crate::runtime_identity::validate_manifest(value)?;
    if !value.entrypoint.is_empty() && !paths::safe_relative(&value.entrypoint) {
        return Err(format!("unsafe entrypoint {:?}", value.entrypoint));
    }
    if value.entrypoint.is_empty() && !value.methods.has_commands()
        && !value.is_environment() && !value.is_data_only()
    {
        return Err("entrypoint is required unless the extension is data-only or declares commands".into());
    }
    if value.api_version == 2 {
        if value.name.trim().is_empty() {
            return Err("name is required".into());
        }
        if value.kind.trim().is_empty() {
            return Err("kind is required".into());
        }
        if !matches!(
            value.kind.as_str(),
            "protocol" | "service" | "network" | "cloud-provider" | "environment"
        ) {
            return Err(format!("unsupported extension kind {:?}", value.kind));
        }
    }
    if value.is_environment()
        && (!value.entrypoint.is_empty()
            || value.controller.is_some()
            || value.socket_activation.is_some()
            || !value.services.is_empty()
            || value.default_enabled)
    {
        return Err(
            "environment packages cannot declare a resident service or default_enabled".into(),
        );
    }
    if !value.healthcheck.type_name.is_empty()
        && (value.healthcheck.type_name != "exec"
            || value
                .healthcheck
                .command
                .first()
                .is_none_or(|command| !paths::safe_relative(command))
            || value.healthcheck.timeout_seconds > 30)
    {
        return Err("healthcheck requires an extension-relative exec command and a timeout up to 30 seconds".into());
    }
    validate_services(value)?;
    validate_socket_activation(value)?;
    validate_directories(&value.directories)?;
    validate_methods(value)?;
    validate_contributions(value)?;
    validate_auth_provider(value)?;
    if let Some(toolbox) = &value.toolbox {
        validate_toolbox(toolbox)?;
    }
    if let Some(toolbar) = &value.toolbar {
        if !paths::safe_relative(&toolbar.entrypoint)
            || !toolbar.entrypoint.starts_with("web/")
            || !toolbar.entrypoint.ends_with(".js")
        {
            return Err(format!(
                "unsafe toolbar entrypoint {:?}",
                toolbar.entrypoint
            ));
        }
    }
    if let Some(console) = &value.console {
        if !paths::safe_relative(&console.entrypoint)
            || !console.entrypoint.starts_with("web/")
            || !console.entrypoint.ends_with(".js")
        {
            return Err(format!("unsafe console entrypoint {:?}", console.entrypoint));
        }
    }
    if let Some(shell) = &value.shell {
        if !paths::safe_relative(&shell.entrypoint)
            || !shell.entrypoint.starts_with("web/")
            || !shell.entrypoint.ends_with(".js")
        {
            return Err(format!("unsafe shell entrypoint {:?}", shell.entrypoint));
        }
    }
    Ok(())
}

fn valid_point_id(id: &str) -> bool {
    let Some((owner, name)) = id.split_once('.') else {
        return false;
    };
    paths::valid_id(owner) && paths::valid_id(name)
}

fn validate_toolbox(toolbox: &ExtensionToolbox) -> Result<(), String> {
    if toolbox.items.len() > 16 {
        return Err("toolbox may contain at most 16 items".into());
    }
    let valid_text = |text: &str, limit: usize| {
        !text.trim().is_empty()
            && text.chars().count() <= limit
            && !text.chars().any(char::is_control)
    };
    let mut seen = std::collections::BTreeSet::new();
    for item in &toolbox.items {
        if item.id.len() < 2 || !paths::valid_id(&item.id) || !seen.insert(&item.id) {
            return Err(format!("invalid or duplicate toolbox id {:?}", item.id));
        }
        if !valid_text(&item.title, 120)
            || item
                .subtitle
                .as_deref()
                .is_some_and(|text| !valid_text(text, 160))
            || item.i18n.len() > 32
        {
            return Err(format!(
                "invalid toolbox title or translations for {:?}",
                item.id
            ));
        }
        for (locale, translation) in &item.i18n {
            if locale.is_empty()
                || locale.len() > 35
                || !locale
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                || !valid_text(&translation.title, 120)
                || translation.subtitle.is_some() != item.subtitle.is_some()
                || translation
                    .subtitle
                    .as_deref()
                    .is_some_and(|text| !valid_text(text, 160))
            {
                return Err(format!("invalid toolbox translation for {:?}", item.id));
            }
        }
        if !matches!(item.presentation.as_str(), "drawer" | "window") {
            return Err(format!("invalid toolbox presentation for {:?}", item.id));
        }
        if !matches!(item.layout.as_str(), "padded" | "edge-to-edge") {
            return Err(format!("invalid toolbox layout for {:?}", item.id));
        }
        if let Some(size) = &item.size {
            if size
                .width
                .into_iter()
                .chain(size.height)
                .any(|n| !(1..=4096).contains(&n))
            {
                return Err(format!(
                    "toolbox dimensions must be from 1 to 4096 for {:?}",
                    item.id
                ));
            }
        }
        if !matches!(item.view.renderer.as_str(), "vue" | "web-component")
            || !paths::safe_relative(&item.view.entrypoint)
            || item
                .view
                .entrypoint
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || !item.view.entrypoint.starts_with("web/")
            || !item.view.entrypoint.ends_with(".js")
        {
            return Err(format!(
                "toolbox view must be Vue or Web Component JavaScript under web/ for {:?}",
                item.id
            ));
        }
        match &item.icon {
            Some(ToolboxIcon::Lucide { name }) => {
                if name.is_empty()
                    || name.len() > 63
                    || !name.as_bytes()[0].is_ascii_lowercase()
                    || !name
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                {
                    return Err(format!("invalid toolbox Lucide icon for {:?}", item.id));
                }
            }
            Some(ToolboxIcon::Custom { path }) => {
                if !paths::safe_relative(path)
                    || path
                        .split('/')
                        .any(|part| part.is_empty() || part == "." || part == "..")
                    || !path.starts_with("web/")
                    || ![".svg", ".png", ".webp"]
                        .iter()
                        .any(|ext| path.to_ascii_lowercase().ends_with(ext))
                {
                    return Err(format!("unsafe toolbox custom icon for {:?}", item.id));
                }
            }
            None => {}
        }
    }
    Ok(())
}

fn validate_contributions(value: &Manifest) -> Result<(), String> {
    let mut points = std::collections::BTreeSet::new();
    for point in &value.extension_points {
        if !valid_point_id(&point.id) || point.version == 0 {
            return Err(format!("invalid extension point {:?}", point.id));
        }
        if !points.insert(&point.id) {
            return Err(format!("duplicate extension point {:?}", point.id));
        }
        for alias in &point.aliases {
            if !valid_point_id(alias) || !points.insert(alias) {
                return Err(format!(
                    "invalid or duplicate extension point alias {alias:?}"
                ));
            }
        }
    }
    let mut entries = std::collections::BTreeSet::new();
    for item in &value.contributions {
        if !valid_point_id(&item.point) || !paths::valid_id(&item.id) || item.version == 0 {
            return Err(format!(
                "invalid contribution {:?}/{:?}",
                item.point, item.id
            ));
        }
        if !entries.insert((&item.point, &item.id)) {
            return Err(format!(
                "duplicate contribution {:?}/{:?}",
                item.point, item.id
            ));
        }
        if !item.method.is_empty() && value.methods.get(&item.method).is_none() {
            return Err(format!(
                "contribution method {:?} is not declared",
                item.method
            ));
        }
        if serde_json::to_vec(&item.data)
            .map_err(|e| e.to_string())?
            .len()
            > 16384
        {
            return Err(format!("contribution {:?} data exceeds 16 KiB", item.id));
        }
    }
    Ok(())
}

#[cfg(test)]
mod contribution_tests {
    use super::*;

    #[test]
    fn contribution_ids_are_scoped_and_methods_declared() {
        let mut manifest = Manifest {
            id: "weather".into(),
            ..Manifest::default()
        };
        manifest.contributions.push(Contribution {
            point: "screen-display.widget".into(),
            id: "temperature".into(),
            version: 1,
            data: serde_json::json!({"title":"Temperature"}),
            method: "state".into(),
        });
        assert!(validate_contributions(&manifest).is_err());
        manifest.contributions[0].method.clear();
        assert!(validate_contributions(&manifest).is_ok());
        manifest.contributions[0].id = "../temperature".into();
        assert!(validate_contributions(&manifest).is_err());
    }

    #[test]
    fn point_names_are_independent_of_the_provider_identity() {
        let mut manifest = Manifest {
            id: "weather".into(),
            ..Manifest::default()
        };
        manifest.extension_points.push(ExtensionPoint {
            id: "extend.weather".into(),
            version: 1,
            aliases: vec!["weather.widget".into()],
        });
        assert!(validate_contributions(&manifest).is_ok());
        manifest.extension_points[0]
            .aliases
            .push("extend.weather".into());
        assert!(validate_contributions(&manifest).is_err());
    }
}

fn validate_socket_activation(value: &Manifest) -> Result<(), String> {
    let Some(socket) = &value.socket_activation else {
        return Ok(());
    };
    if value.controller.is_some() || value.entrypoint.is_empty() || value.settings_reload == "watch"
    {
        return Err("socket_activation requires an entrypoint without a controller and restart-based settings".into());
    }
    if !value
        .permissions
        .iter()
        .any(|permission| permission == "network")
    {
        return Err("socket_activation requires network permission".into());
    }
    for (setting, kind) in [
        (&socket.address_setting, "string"),
        (&socket.port_setting, "integer"),
    ] {
        if !paths::valid_method_name(setting)
            || value
                .settings_schema
                .properties
                .get(setting)
                .map(|property| property.type_name.as_str())
                != Some(kind)
        {
            return Err(format!(
                "socket_activation setting {setting:?} must declare type {kind}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod socket_activation_tests {
    use super::*;

    #[test]
    fn socket_activation_requires_network_and_typed_settings() {
        let mut manifest: Manifest = serde_json::from_value(serde_json::json!({
            "id":"vnc", "version":"1.1.3", "entrypoint":"bin/vnc",
            "permissions":["network"],
            "socket_activation":{"address_setting":"listen_address","port_setting":"port"},
            "settings_schema":{"properties":{"listen_address":{"type":"string"},"port":{"type":"integer"}}}
        })).unwrap();
        assert!(validate_socket_activation(&manifest).is_ok());
        manifest.permissions.clear();
        assert!(validate_socket_activation(&manifest).is_err());
        manifest.permissions.push("network".into());
        manifest
            .settings_schema
            .properties
            .get_mut("port")
            .unwrap()
            .type_name = "string".into();
        assert!(validate_socket_activation(&manifest).is_err());
        manifest
            .settings_schema
            .properties
            .get_mut("port")
            .unwrap()
            .type_name = "integer".into();
        manifest.entrypoint.clear();
        assert!(validate_socket_activation(&manifest).is_err());
    }
}

fn validate_services(value: &Manifest) -> Result<(), String> {
    if value.services.len() > 16 {
        return Err("extension may declare at most 16 services".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for service in &value.services {
        if !paths::valid_method_name(&service.id) || !seen.insert(&service.id) {
            return Err(format!("invalid or duplicate service id {:?}", service.id));
        }
        if !service.unit.is_empty()
            && !paths::valid_extension_service_unit(&value.id, &service.unit)
        {
            return Err(format!(
                "service {:?} declares an unsafe unit {:?}",
                service.id, service.unit
            ));
        }
    }
    Ok(())
}

fn validate_methods(value: &Manifest) -> Result<(), String> {
    for method in value.methods.values() {
        if !paths::valid_method_name(&method.name) {
            return Err(format!("invalid public method name {:?}", method.name));
        }
        if method.writes_userdata
            && value.permissions.iter().any(|item| item == "opkg-admin")
        {
            return Err(format!("method {:?} cannot use writes_userdata with opkg-admin", method.name));
        }
        if method.command.is_empty() {
            if value.controller.is_none() {
                return Err(format!(
                    "method {:?} requires command or controller",
                    method.name
                ));
            }
        } else {
            if value.controller.is_some() {
                return Err(format!(
                    "method {:?} cannot declare command with controller",
                    method.name
                ));
            }
            if !paths::safe_relative(&method.command[0])
                || method
                    .command
                    .iter()
                    .any(|argument| argument.is_empty() || argument.contains('\0'))
            {
                return Err(format!("invalid command for method {:?}", method.name));
            }
            let timeout = if method.timeout_seconds == 0 {
                10
            } else {
                method.timeout_seconds
            };
            let auth_method = value
                .auth_provider
                .as_ref()
                .map(|provider| provider.method.as_str())
                == Some(method.name.as_str());
            let max_timeout = if auth_method { 300 } else { 30 };
            if timeout < 1 || timeout > max_timeout {
                return Err(format!(
                    "method {:?} timeout must be between 1 and {max_timeout} seconds",
                    method.name
                ));
            }
        }
        let mut names = std::collections::BTreeSet::new();
        let mut optional_seen = false;
        for argument in &method.args {
            if !paths::valid_method_name(&argument.name) || !names.insert(&argument.name) {
                return Err(format!(
                    "invalid or duplicate argument {:?} for method {:?}",
                    argument.name, method.name
                ));
            }
            if !matches!(
                argument.type_name.as_str(),
                "string" | "integer" | "number" | "boolean"
            ) {
                return Err(format!(
                    "unsupported type {:?} for method argument {:?}",
                    argument.type_name, argument.name
                ));
            }
            if argument.secret && argument.type_name != "string" {
                return Err(format!(
                    "secret method argument {:?} must be a string",
                    argument.name
                ));
            }
            if !argument.secret && optional_seen && argument.required {
                return Err(format!(
                    "required argument {:?} cannot follow an optional argument",
                    argument.name
                ));
            }
            if !argument.secret {
                optional_seen |= !argument.required;
            }
        }
    }
    Ok(())
}

fn validate_auth_ui(path: &str, label: &str) -> Result<(), String> {
    if path.is_empty() {
        return Ok(());
    }
    if !paths::safe_relative(path)
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || !path.starts_with("web/")
        || !path.ends_with(".js")
    {
        return Err(format!("unsafe auth provider {label} {path:?}"));
    }
    Ok(())
}

fn validate_auth_provider(value: &Manifest) -> Result<(), String> {
    let Some(provider) = &value.auth_provider else {
        return Ok(());
    };
    if !paths::valid_method_name(&provider.method) {
        return Err(format!(
            "invalid auth provider method {:?}",
            provider.method
        ));
    }
    if value.methods.get(&provider.method).is_none() {
        return Err(format!(
            "auth provider method {:?} is not declared",
            provider.method
        ));
    }
    if !provider.cancel_method.is_empty() {
        if !paths::valid_method_name(&provider.cancel_method) {
            return Err(format!(
                "invalid auth provider cancel method {:?}",
                provider.cancel_method
            ));
        }
        if value.methods.get(&provider.cancel_method).is_none() {
            return Err(format!(
                "auth provider cancel method {:?} is not declared",
                provider.cancel_method
            ));
        }
    }
    validate_auth_ui(&provider.login, "login")?;
    validate_auth_ui(&provider.enroll, "enroll")?;
    Ok(())
}

fn valid_homepage(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if scheme != "http" && scheme != "https" {
        return false;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !host.is_empty() && !host.contains('@')
}

pub(crate) fn valid_directory_name(name: &str) -> bool {
    name.len() <= 255 && !name.chars().any(char::is_control)
}

fn validate_directories(directories: &[ManifestDirectory]) -> Result<(), String> {
    if directories.len() > 8 {
        return Err("extension may declare at most 8 directories".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for directory in directories {
        if !valid_directory_name(&directory.name) {
            return Err(format!("invalid directory name for {:?}", directory.id));
        }
        if !paths::valid_id(&directory.id) {
            return Err(format!("invalid directory id {:?}", directory.id));
        }
        if !seen.insert(&directory.id) {
            return Err(format!("duplicate directory id {:?}", directory.id));
        }
        if !paths::valid_directory_kind(&directory.kind) {
            return Err(format!("invalid directory kind {:?}", directory.kind));
        }
        if !directory.role.is_empty() && !paths::valid_directory_kind(&directory.role) {
            return Err(format!("invalid directory role {:?}", directory.role));
        }
        if !paths::safe_relative(&directory.path) {
            return Err(format!("unsafe directory path {:?}", directory.path));
        }
        if directory.location != "package" && directory.location != "data" {
            return Err(format!(
                "directory {:?} location must be package or data",
                directory.id
            ));
        }
        if directory.writable && directory.location != "data" {
            return Err(format!(
                "directory {:?} is writable but not stored in data",
                directory.id
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_installation_only_accepts_missing_payload() {
        let root =
            std::env::temp_dir().join(format!("onekvm-missing-manifest-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        assert!(load_installation_root("terminal", "0.1.8", root.clone())
            .unwrap()
            .is_none());
        fs::write(root.join("manifest.json"), b"invalid json").unwrap();
        assert!(load_installation_root("terminal", "0.1.8", root.clone()).is_err());
        fs::remove_file(root.join("manifest.json")).unwrap();
        fs::create_dir(root.join("manifest.json")).unwrap();
        assert!(load_installation_root("terminal", "0.1.8", root.clone()).is_err());
        fs::remove_dir_all(root).unwrap();
        assert!(load_installed_optional("../escape", "0.1.8").is_err());
        assert!(load_installed_optional("terminal", "../escape").is_err());
    }

    #[test]
    fn toolbox_protocol_bounds_and_paths() {
        let valid = serde_json::json!({"items":[{"id":"inspect","title":"Inspector","subtitle":"Inspect this device","i18n":{"zh":{"title":"检查器","subtitle":"检查这台设备"}},"presentation":"window","layout":"edge-to-edge","size":{"width":4096,"height":1},"view":{"renderer":"vue","entrypoint":"web/inspect.js"}}]});
        let parse = |v| serde_json::from_value::<ExtensionToolbox>(v).unwrap();
        validate_toolbox(&parse(valid.clone())).unwrap();
        let mut web_component = valid.clone();
        web_component["items"][0]["view"]["renderer"] = serde_json::json!("web-component");
        validate_toolbox(&parse(web_component)).unwrap();
        let mut unsupported = valid.clone();
        unsupported["items"][0]["view"]["renderer"] = serde_json::json!("html");
        assert!(validate_toolbox(&parse(unsupported)).is_err());
        for path in [
            "/web/view.js",
            "web/../view.js",
            "web//view.js",
            "web/./view.js",
            "web/view.css",
            "bin/view.js",
        ] {
            let mut value = valid.clone();
            value["items"][0]["view"]["entrypoint"] = serde_json::json!(path);
            assert!(validate_toolbox(&parse(value)).is_err(), "{path}");
        }
        for width in [0, 4097] {
            let mut v = valid.clone();
            v["items"][0]["size"]["width"] = serde_json::json!(width);
            assert!(validate_toolbox(&parse(v)).is_err());
        }
        let mut duplicate = valid.clone();
        let item = duplicate["items"][0].clone();
        duplicate["items"].as_array_mut().unwrap().push(item);
        assert!(validate_toolbox(&parse(duplicate))
            .unwrap_err()
            .contains("duplicate"));
        let mut excessive = valid.clone();
        excessive["items"] = serde_json::json!(vec![valid["items"][0].clone(); 17]);
        assert!(validate_toolbox(&parse(excessive))
            .unwrap_err()
            .contains("16"));
        let mut missing_subtitle = valid.clone();
        missing_subtitle["items"][0]["i18n"]["zh"]
            .as_object_mut()
            .unwrap()
            .remove("subtitle");
        assert!(validate_toolbox(&parse(missing_subtitle))
            .unwrap_err()
            .contains("translation"));
        let mut long_subtitle = valid.clone();
        long_subtitle["items"][0]["subtitle"] = serde_json::json!("x".repeat(161));
        assert!(validate_toolbox(&parse(long_subtitle)).is_err());
        let mut invalid_layout = valid.clone();
        invalid_layout["items"][0]["layout"] = serde_json::json!("bleed");
        assert!(validate_toolbox(&parse(invalid_layout))
            .unwrap_err()
            .contains("layout"));
        let mut unknown = valid;
        unknown["items"][0]["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ExtensionToolbox>(unknown).is_err());
    }

    #[test]
    fn command_methods_are_an_array_with_typed_arguments() {
        let data = format!(
            r#"{{
                "manifest_version": 1,
                "id": "edid-editor",
                "i18n": {{"default": {{"name": "EDID", "description": "Editor"}}}},
                "version": "1.0.0",
                "api_version": 2,
                "architecture": "{}",
                "kind": "service",
                "methods": [{{
                    "name": "read",
                    "command": ["bin/editor", "read"],
                    "args": [{{"name": "id", "type": "string", "required": true}}]
                }}]
            }}"#,
            runtime_architecture()
        );
        let manifest = decode_manifest(data.as_bytes()).unwrap();
        let method = manifest.methods.get("read").unwrap();
        assert_eq!(method.command, ["bin/editor", "read"]);
        assert!(method.args[0].required);
        assert!(manifest.entrypoint.is_empty());
    }

    #[test]
    fn supported_extension_kinds_are_accepted_and_unknown_kinds_are_rejected() {
        let data = format!(
            r#"{{
                "manifest_version": 1,
                "id": "cloud-example",
                "i18n": {{"default": {{"name": "Example Cloud", "description": "Cloud provider"}}}},
                "version": "1.0.0",
                "api_version": 2,
                "architecture": "{}",
                "kind": "cloud-provider",
                "entrypoint": "bin/cloud-example"
            }}"#,
            runtime_architecture()
        );
        for kind in ["service", "protocol", "network", "cloud-provider"] {
            let manifest =
                decode_manifest(data.replace("cloud-provider", kind).as_bytes()).unwrap();
            assert_eq!(manifest.kind, kind);
        }

        let unknown = data.replace("cloud-provider", "cloud-protocol");
        assert_eq!(
            decode_manifest(unknown.as_bytes()).unwrap_err(),
            "unsupported extension kind \"cloud-protocol\""
        );
    }

    #[test]
    fn environments_are_install_only_and_cannot_start_resident_services() {
        let data = serde_json::json!({
            "id": "network-environment", "name": "Network environment",
            "version": "1.0.0", "api_version": 2, "kind": "environment",
            "kernel_modules": ["wireguard"]
        });
        let manifest = decode_manifest(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(manifest.is_environment());
        for (field, value) in [
            ("entrypoint", serde_json::json!("bin/daemon")),
            ("default_enabled", serde_json::json!(true)),
            ("services", serde_json::json!([{"id": "daemon"}])),
        ] {
            let mut invalid = data.clone();
            invalid[field] = value;
            assert!(decode_manifest(&serde_json::to_vec(&invalid).unwrap())
                .unwrap_err()
                .contains("environment packages cannot declare a resident service"));
        }
    }

    #[test]
    fn console_entrypoint_is_explicit_safe_web_javascript() {
        let data = serde_json::json!({
            "id": "console-example", "name": "Console example", "version": "1.0.0",
            "api_version": 2, "kind": "service", "entrypoint": "bin/noop",
            "console": {"entrypoint": "web/console.js"}
        });
        let manifest = decode_manifest(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert_eq!(manifest.console.unwrap().entrypoint, "web/console.js");
        for path in ["../console.js", "/web/console.js", "web/../console.js", "web/console.html", "web\\console.js"] {
            let mut invalid = data.clone();
            invalid["console"]["entrypoint"] = serde_json::json!(path);
            assert!(decode_manifest(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }
        let mut invalid = data;
        invalid["console"]["code"] = serde_json::json!("alert(1)");
        assert!(decode_manifest(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }

    #[test]
    fn shell_entrypoint_must_be_web_javascript() {
        let data = format!(
            r#"{{
                "manifest_version": 1,
                "id": "shell-example",
                "i18n": {{"default": {{"name": "Shell", "description": "Shell methods"}}}},
                "version": "1.0.0",
                "api_version": 2,
                "architecture": "{}",
                "kind": "service",
                "entrypoint": "bin/shell-example",
                "shell": {{"entrypoint": "web/shell.js"}}
            }}"#,
            runtime_architecture()
        );
        let manifest = decode_manifest(data.as_bytes()).unwrap();
        assert_eq!(manifest.shell.unwrap().entrypoint, "web/shell.js");

        let unsafe_path = data.replace("web/shell.js", "../shell.js");
        assert_eq!(
            decode_manifest(unsafe_path.as_bytes()).unwrap_err(),
            "unsafe shell entrypoint \"../shell.js\""
        );
    }

    #[test]
    fn auth_provider_requires_declared_methods_and_web_js() {
        let architecture = runtime_architecture();
        let data = format!(
            r#"{{
                "manifest_version": 1,
                "id": "nanokvm-boot-confirm",
                "i18n": {{"default": {{"name": "BOOT", "description": "Confirm"}}}},
                "version": "1.0.0",
                "api_version": 2,
                "architecture": "{architecture}",
                "kind": "service",
                "methods": [
                    {{"name": "confirm", "command": ["bin/confirm"], "timeout_seconds": 120}},
                    {{"name": "cancel", "command": ["bin/cancel"], "timeout_seconds": 5}}
                ],
                "auth_provider": {{
                    "method": "confirm",
                    "cancel_method": "cancel",
                    "login": "web/login.js",
                    "enroll": "web/enroll.js"
                }}
            }}"#
        );
        let manifest = decode_manifest(data.as_bytes()).unwrap();
        let provider = manifest.auth_provider.unwrap();
        assert_eq!(provider.method, "confirm");
        assert_eq!(provider.cancel_method, "cancel");

        let missing_method = data.replace(r#""method": "confirm""#, r#""method": "missing""#);
        assert!(decode_manifest(missing_method.as_bytes()).is_err());
        let bad_login = data.replace("web/login.js", "bin/login.js");
        assert!(decode_manifest(bad_login.as_bytes()).is_err());
    }

    #[test]
    fn legacy_controller_method_object_remains_supported() {
        let data = format!(
            r#"{{
                "manifest_version": 1,
                "id": "legacy-controller",
                "i18n": {{"default": {{"name": "Legacy", "description": "Controller"}}}},
                "version": "1.0.0",
                "api_version": 2,
                "architecture": "{}",
                "kind": "service",
                "entrypoint": "bin/legacy",
                "controller": {{
                    "runtime": "executable",
                    "entrypoint": "bin/legacy",
                    "timeout_seconds": 5
                }},
                "methods": {{"status": {{}}}}
            }}"#,
            runtime_architecture()
        );
        let manifest = decode_manifest(data.as_bytes()).unwrap();
        assert_eq!(manifest.methods.get("status").unwrap().name, "status");
    }

    #[test]
    fn service_unit_is_limited_to_the_extension_namespace() {
        let data = format!(
            r#"{{
                "manifest_version": 1,
                "id": "samba",
                "i18n": {{"default": {{"name": "Samba", "description": "SMB"}}}},
                "version": "1.0.0",
                "api_version": 2,
                "architecture": "{}",
                "kind": "service",
                "methods": [{{"name": "status", "command": ["bin/samba", "status"]}}],
                "services": [{{"id": "manager", "unit": "onekvm-samba-manager.service"}}]
            }}"#,
            runtime_architecture()
        );
        let manifest = decode_manifest(data.as_bytes()).unwrap();
        assert_eq!(manifest.services[0].unit, "onekvm-samba-manager.service");

        let unsafe_data = data.replace(
            "onekvm-samba-manager.service",
            "onekvm-extension-host.service",
        );
        assert!(decode_manifest(unsafe_data.as_bytes()).is_err());
    }
}
