use core::sync::atomic::{AtomicU64, Ordering};
use bootloader_api::info::{MemoryRegionKind, MemoryRegions};
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::mapper::TranslateResult;
use x86_64::structures::paging::{FrameAllocator, OffsetPageTable, PageTable, PageTableFlags, PhysFrame, Size4KiB, Translate};
use x86_64::{PhysAddr, VirtAddr};

static PHYSICAL_MEMORY_OFFSET: AtomicU64 = AtomicU64::new(0);

pub unsafe fn init(physical_memory_offset: VirtAddr) -> OffsetPageTable<'static> {
    PHYSICAL_MEMORY_OFFSET.store(physical_memory_offset.as_u64(), Ordering::Relaxed);
    let level_4_table = active_level_4_table(physical_memory_offset);
    OffsetPageTable::new(level_4_table, physical_memory_offset)
}

pub fn is_user_readable(start: u64, len: usize) -> bool {
    check_user_pages(start, len, PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE)
}

#[allow(dead_code)]
pub fn is_user_writable(start: u64, len: usize) -> bool {
    check_user_pages(
        start,
        len,
        PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE,
    )
}

fn check_user_pages(start: u64, len: usize, required_flags: PageTableFlags) -> bool {
    let offset_u64 = PHYSICAL_MEMORY_OFFSET.load(Ordering::Relaxed);
    if offset_u64 == 0 || len == 0 {
        return false;
    }
    let Some(end) = start.checked_add(len as u64) else {
        return false;
    };
    let phys_offset = VirtAddr::new(offset_u64);
    let mapper = unsafe { OffsetPageTable::new(active_level_4_table(phys_offset), phys_offset) };
    let mut addr = start & !0xFFF;
    while addr < end {
        match mapper.translate(VirtAddr::new(addr)) {
            TranslateResult::Mapped { flags, .. } => {
                if !flags.contains(required_flags) {
                    return false;
                }
            }
            _ => return false,
        }
        addr = match addr.checked_add(4096) {
            Some(next) => next,
            None => break,
        };
    }
    true
}

unsafe fn active_level_4_table(physical_memory_offset: VirtAddr) -> &'static mut PageTable {
    let (level_4_table_frame, _) = Cr3::read();
    let phys = level_4_table_frame.start_address();
    let virt = physical_memory_offset + phys.as_u64();
    let page_table_ptr: *mut PageTable = virt.as_mut_ptr();
    &mut *page_table_ptr
}

pub struct BootInfoFrameAllocator {
    memory_map: &'static MemoryRegions,
    region_idx: usize,
    frame_offset: u64,
    free_list: alloc::vec::Vec<PhysFrame>,
}

impl BootInfoFrameAllocator {
    pub unsafe fn init(memory_map: &'static MemoryRegions) -> Self {
        Self {
            memory_map,
            region_idx: 0,
            frame_offset: 0,
            free_list: alloc::vec::Vec::new(),
        }
    }

    pub fn deallocate_frame(&mut self, frame: PhysFrame) {
        self.free_list.push(frame);
    }
}

unsafe impl FrameAllocator<Size4KiB> for BootInfoFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        if let Some(frame) = self.free_list.pop() {
            return Some(frame);
        }
        while self.region_idx < self.memory_map.len() {
            let region = &self.memory_map[self.region_idx];
            if region.kind == MemoryRegionKind::Usable {
                let aligned_start = (region.start.saturating_add(4095)) & !4095;
                let aligned_end = region.end & !4095;
                if let Some(offset) = self.frame_offset.checked_mul(4096) {
                    if let Some(addr) = aligned_start.checked_add(offset) {
                        if addr.saturating_add(4096) <= aligned_end {
                            self.frame_offset += 1;
                            return Some(PhysFrame::containing_address(PhysAddr::new(addr)));
                        }
                    }
                }
            }
            self.region_idx += 1;
            self.frame_offset = 0;
        }
        None
    }
}

/// Isolated per-process virtual address space (PML4 root frame).
#[allow(dead_code)]
pub struct AddressSpace {
    pub pml4_frame: PhysFrame<Size4KiB>,
}

#[allow(dead_code)]
impl AddressSpace {
    /// Allocates a new PML4 table and copies the kernel-half entries (256..512)
    /// from the currently active `CR3` so kernel mappings remain shared.
    pub fn new(
        frame_allocator: &mut impl FrameAllocator<Size4KiB>,
        physical_memory_offset: VirtAddr,
    ) -> Option<Self> {
        let pml4_frame = frame_allocator.allocate_frame()?;
        let (active_frame, _) = Cr3::read();

        let src_virt = physical_memory_offset + active_frame.start_address().as_u64();
        let dst_virt = physical_memory_offset + pml4_frame.start_address().as_u64();

        unsafe {
            let src_table = &*(src_virt.as_ptr::<PageTable>());
            let dst_table = &mut *(dst_virt.as_mut_ptr::<PageTable>());
            dst_table.zero();
            for i in 256..512 {
                dst_table[i] = src_table[i].clone();
            }
        }

        Some(Self { pml4_frame })
    }

    /// Switches `CR3` to this address space.
    ///
    /// # Safety
    /// The PML4 frame must contain valid kernel-half mappings.
    pub unsafe fn activate(&self) {
        let (_, flags) = Cr3::read();
        Cr3::write(self.pml4_frame, flags);
    }
}
