use core::arch::x86_64::__cpuid_count;
use x86_64::registers::control::{Cr4, Cr4Flags};
use x86_64::registers::model_specific::{Efer, EferFlags};

/// Enables hardware security features supported by the CPU:
/// - `NXE` (No-Execute Enable) in `EFER`
/// - `SMEP` (Supervisor Mode Execution Prevention) in `CR4`
/// - `SMAP` (Supervisor Mode Access Prevention) in `CR4`
pub fn init_security_features() {
    unsafe {
        Efer::update(|flags| {
            flags.insert(EferFlags::NO_EXECUTE_ENABLE);
        });
    }

    let cpuid7 = __cpuid_count(7, 0);
    let has_smep = (cpuid7.ebx & (1 << 7)) != 0;
    let has_smap = (cpuid7.ebx & (1 << 20)) != 0;

    unsafe {
        Cr4::update(|flags| {
            if has_smep {
                flags.insert(Cr4Flags::SUPERVISOR_MODE_EXECUTION_PROTECTION);
            }
            if has_smap {
                flags.insert(Cr4Flags::SUPERVISOR_MODE_ACCESS_PREVENTION);
            }
        });
    }
}
