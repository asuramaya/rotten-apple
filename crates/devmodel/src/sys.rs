//! Raw Xen dm_op/ioreq bindings, generated from `wrapper.h` by `build.rs`.
//! Unsafe, C-shaped. Nothing outside `probe` should touch this directly —
//! see that module for the safe(r) orchestration.

#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(dead_code)] // wide binding surface; most unused at this stage
#![allow(unsafe_op_in_unsafe_fn)]
#![allow(clippy::all)]

include!(concat!(env!("OUT_DIR"), "/devmodel_sys.rs"));
