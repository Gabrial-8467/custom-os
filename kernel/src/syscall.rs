use crate::fb_print;
use core::slice;

pub const SYS_WRITE: u64 = 1;
pub const SYS_EXIT: u64 = 60;

pub fn dispatch(syscall_num: u64, arg1: u64, arg2: u64, _arg3: u64) -> u64 {
    match syscall_num {
        SYS_WRITE => {
            let ptr = arg1 as *const u8;
            let len = arg2 as usize;
            if ptr.is_null()
                || len == 0
                || len > 4096
                || (ptr as usize).checked_add(len).is_none()
                || x86_64::VirtAddr::try_new(ptr as u64).is_err()
            {
                return u64::MAX;
            }
            let bytes = unsafe { slice::from_raw_parts(ptr, len) };
            if let Ok(s) = core::str::from_utf8(bytes) {
                fb_print!("{}", s);
                len as u64
            } else {
                u64::MAX
            }
        }
        SYS_EXIT => 0,
        _ => u64::MAX,
    }
}

pub fn sys_write(msg: &str) {
    unsafe {
        core::arch::asm!(
            "int 0x80",
            in("rax") SYS_WRITE,
            in("rdi") msg.as_ptr(),
            in("rsi") msg.len(),
            in("rdx") 0u64,
            options(nostack)
        );
    }
}
