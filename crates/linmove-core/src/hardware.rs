//! PCI GPU discovery via sysfs, EFI Secure Boot detection, and distro-aware
//! GPU driver advisory recommendations.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use crate::model::{DistroFamily, GpuInfo, GpuVendor, HardwareRecommendation};

const SYSFS_PCI_DEVICES: &str = "/sys/bus/pci/devices";
const EFI_VARS_DIR: &str = "/sys/firmware/efi/efivars";

/// Probes PCI display adapters (`0x03xxxx` VGA/3D/Display controllers) under `sysfs_pci_root`.
pub fn probe_gpus_from_sysfs(sysfs_pci_root: &Path) -> Vec<GpuInfo> {
    let Ok(entries) = fs::read_dir(sysfs_pci_root) else {
        return Vec::new();
    };

    let mut device_dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    device_dirs.sort();

    let mut gpus = Vec::new();
    for dev_dir in device_dirs {
        if !dev_dir.is_dir() {
            continue;
        }
        let Ok(class_raw) = fs::read_to_string(dev_dir.join("class")) else {
            continue;
        };
        if !is_display_controller_class(&class_raw) {
            continue;
        }

        let vendor_raw = fs::read_to_string(dev_dir.join("vendor")).unwrap_or_default();
        let device_raw = fs::read_to_string(dev_dir.join("device")).unwrap_or_default();

        let vendor = parse_pci_vendor(&vendor_raw);
        let vendor_hex = normalize_pci_hex_id(&vendor_raw);
        let device_hex = normalize_pci_hex_id(&device_raw);
        let active_driver = read_active_pci_driver(&dev_dir);
        let model = resolve_gpu_model(vendor, &vendor_hex, &device_hex);

        gpus.push(GpuInfo {
            vendor,
            model,
            active_driver,
        });
    }

    gpus
}

/// Probes locally attached GPUs from `/sys/bus/pci/devices`.
pub fn probe_local_gpus() -> Vec<GpuInfo> {
    probe_gpus_from_sysfs(Path::new(SYSFS_PCI_DEVICES))
}

fn is_display_controller_class(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    let hex_digits = trimmed.strip_prefix("0x").unwrap_or(&trimmed);
    u32::from_str_radix(hex_digits, 16)
        .map(|val| (val >> 16) == 0x03)
        .unwrap_or(false)
}

fn parse_pci_vendor(raw: &str) -> GpuVendor {
    match normalize_pci_hex_id(raw).as_str() {
        "10de" => GpuVendor::Nvidia,
        "1002" => GpuVendor::Amd,
        "8086" => GpuVendor::Intel,
        _ => GpuVendor::Unknown,
    }
}

fn normalize_pci_hex_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    trimmed.strip_prefix("0x").unwrap_or(&trimmed).to_string()
}

fn read_active_pci_driver(dev_dir: &Path) -> Option<String> {
    if let Ok(target) = fs::read_link(dev_dir.join("driver")) {
        if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    let uevent = fs::read_to_string(dev_dir.join("uevent")).ok()?;
    for line in uevent.lines() {
        if let Some(drv) = line.trim().strip_prefix("DRIVER=") {
            let trimmed = drv.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn resolve_gpu_model(vendor: GpuVendor, vendor_hex: &str, device_hex: &str) -> String {
    let vendor_label = match vendor {
        GpuVendor::Nvidia => "NVIDIA",
        GpuVendor::Amd => "AMD",
        GpuVendor::Intel => "Intel",
        GpuVendor::Unknown => "Unknown",
    };

    if !vendor_hex.is_empty() && !device_hex.is_empty() {
        if let Some(pci_name) = lookup_pci_ids_device_name(vendor_hex, device_hex) {
            return format!("{vendor_label} {pci_name}");
        }
        return format!("{vendor_label} GPU (0x{device_hex})");
    }

    format!("{vendor_label} GPU")
}

fn lookup_pci_ids_device_name(vendor_hex: &str, device_hex: &str) -> Option<String> {
    const PCI_IDS_PATHS: &[&str] = &[
        "/usr/share/hwdata/pci.ids",
        "/usr/share/misc/pci.ids",
        "/usr/share/pci.ids",
    ];
    for path in PCI_IDS_PATHS {
        let Ok(file) = fs::File::open(path) else {
            continue;
        };
        let reader = BufReader::new(file);
        let mut in_vendor = false;
        for line in reader.lines().map_while(Result::ok) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !line.starts_with('\t') {
                if in_vendor {
                    break;
                }
                if let Some((vid, _)) = split_pci_id_line(&line) {
                    in_vendor = vid.eq_ignore_ascii_case(vendor_hex);
                }
                continue;
            }
            if in_vendor && line.starts_with('\t') && !line.starts_with("\t\t") {
                if let Some((did, name)) = split_pci_id_line(line.trim_start_matches('\t')) {
                    if did.eq_ignore_ascii_case(device_hex) {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    None
}

fn split_pci_id_line(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_end();
    let idx = trimmed.find(char::is_whitespace)?;
    let id = &trimmed[..idx];
    let rest = trimmed[idx..].trim_start();
    if id.len() == 4 && id.bytes().all(|b| b.is_ascii_hexdigit()) && !rest.is_empty() {
        Some((id, rest))
    } else {
        None
    }
}

/// Checks whether UEFI Secure Boot is enabled by inspecting `SecureBoot-*` in `efivars_dir`
/// (in Linux efivarfs, byte index 4 == `1` indicates Secure Boot is enabled).
pub fn detect_secure_boot(efivars_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(efivars_dir) else {
        return false;
    };

    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            name.to_str()
                .filter(|s| s.starts_with("SecureBoot-"))
                .map(|_| entry.path())
        })
        .collect();
    candidates.sort();

    for path in candidates {
        if let Ok(bytes) = fs::read(&path) {
            if bytes.len() >= 5 && bytes[4] == 1 {
                return true;
            }
        }
    }

    false
}

/// Probes UEFI Secure Boot state from `/sys/firmware/efi/efivars`.
pub fn probe_local_secure_boot() -> bool {
    detect_secure_boot(Path::new(EFI_VARS_DIR))
}

/// Produces opt-in hardware driver recommendations for Receiver GPUs, flagging NVIDIA adapters
/// lacking an active `nvidia` kernel driver with distro-specific install instructions and
/// Secure Boot MOK signing warnings when enabled.
pub fn advise_gpu_drivers(
    gpus: &[GpuInfo],
    distro: DistroFamily,
    secure_boot: bool,
) -> Vec<HardwareRecommendation> {
    let mut recs = Vec::new();

    for gpu in gpus {
        if gpu.vendor != GpuVendor::Nvidia {
            continue;
        }
        let nvidia_active = gpu.active_driver.as_deref().is_some_and(|drv| {
            drv.eq_ignore_ascii_case("nvidia") || drv.eq_ignore_ascii_case("nvidia-drm")
        });
        if nvidia_active {
            continue;
        }

        let current_driver = gpu.active_driver.as_deref().unwrap_or("none");
        let driver_summary = format!(
            "NVIDIA {} detected without active proprietary NVIDIA driver (current driver: {current_driver})",
            gpu.model
        );
        let (install_hint, action_token) = match distro {
            DistroFamily::DebianApt => (
                "Run `sudo ubuntu-drivers install` (or install the recommended nvidia-driver package) and reboot."
                    .to_string(),
                Some("ubuntu-drivers".to_string()),
            ),
            DistroFamily::FedoraDnf => (
                "Enable RPM Fusion nonfree and run `sudo dnf install akmod-nvidia xorg-x11-drv-nvidia-cuda`, then wait for kmod build and reboot."
                    .to_string(),
                Some("fedora-nvidia-akmod".to_string()),
            ),
            DistroFamily::ArchPacman => (
                "Run `sudo pacman -S nvidia-dkms nvidia-utils` (or `sudo pacman -S nvidia nvidia-utils` for the standard kernel) and reboot."
                    .to_string(),
                Some("arch-nvidia-dkms".to_string()),
            ),
            DistroFamily::Generic => (
                "Install the proprietary NVIDIA driver package for your distribution and reboot."
                    .to_string(),
                None,
            ),
        };

        recs.push(HardwareRecommendation {
            gpu: gpu.clone(),
            driver_summary,
            install_hint,
            action_token,
            secure_boot_warning: secure_boot,
            requires_admin: true,
        });
    }

    recs
}
