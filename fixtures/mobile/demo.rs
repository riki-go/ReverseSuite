#![feature(no_core, lang_items)]
#![no_core]
#![no_std]
#![allow(internal_features)]
#[lang="pointee_sized"] pub trait PointeeSized {}
#[lang="meta_sized"] pub trait MetaSized: PointeeSized {}
#[lang="sized"] pub trait Sized: MetaSized {}
#[lang="copy"] pub trait Copy {}
#[lang="sync"] pub unsafe trait Sync {}
unsafe impl<T, const N: usize> Sync for [T; N] {}
impl<T: Copy, const N: usize> Copy for [T; N] {}
impl Copy for u8 {} impl Copy for i32 {} impl<T> Copy for *const T {}
impl<'a, T: PointeeSized> Copy for &'a T {}
#[cfg_attr(target_vendor="apple", unsafe(link_section="__TEXT,__cstring,cstring_literals"))]
#[cfg_attr(not(target_vendor="apple"), unsafe(link_section=".rodata"))]
#[unsafe(no_mangle)] pub static HELLO: [u8; 24] = *b"https://demo.test/login\0";
unsafe extern "C" { fn puts(p: *const u8) -> i32; }
#[unsafe(no_mangle)] #[inline(never)] pub extern "C" fn helper_b() -> i32 { unsafe { puts(&HELLO as *const [u8;24] as *const u8); puts(&HELLO as *const [u8;24] as *const u8); } 7 }
#[unsafe(no_mangle)] #[inline(never)] pub extern "C" fn helper_a() -> i32 { helper_b(); helper_b(); 5 }
#[unsafe(no_mangle)] pub extern "C" fn main() -> i32 { helper_a(); helper_b(); 0 }
#[lang="drop_glue"] fn drop_glue<T: PointeeSized>(_: *mut T) {}
