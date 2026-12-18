use bootloader_api::info::{MemoryRegionKind, MemoryRegions};
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{FrameAllocator, OffsetPageTable, PageTable, PhysFrame, Size4KiB};
use x86_64::{PhysAddr, VirtAddr};

pub unsafe fn init(physical_memory_offset: VirtAddr) -> OffsetPageTable<'static> {
    let level_4_table = active_level_4_table(physical_memory_offset);
    OffsetPageTable::new(level_4_table, physical_memory_offset)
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
    next: usize,
}

impl BootInfoFrameAllocator {
    pub unsafe fn init(memory_map: &'static MemoryRegions) -> Self {
        Self {
            memory_map,
            next: 0,
        }
    }

    fn usable_frames(&self) -> impl Iterator<Item = PhysFrame> + '_ {
        self.memory_map
            .iter()
            .filter(|r| r.kind == MemoryRegionKind::Usable)
            .map(|r| r.start..r.end)
            .flat_map(|r| r.step_by(4096))
            .map(|addr| PhysFrame::containing_address(PhysAddr::new(addr)))
    }
}

unsafe impl FrameAllocator<Size4KiB> for BootInfoFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        let frame = self.usable_frames().nth(self.next);
        self.next += 1;
        frame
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
