//! Private C ABI. Package indices originate in this pool and are never reused.
//! All returned strings are copied before the next call into libsolv.
use super::{Change, Error, Nevra, RpmMd, Rule};
use std::{
    collections::BTreeSet,
    ffi::{c_char, c_int, c_void, CStr, CString},
    ptr::{self, NonNull},
};

extern "C" {
    fn rhm_new(arch: *const c_char) -> *mut c_void;
    fn rhm_free(p: *mut c_void);
    fn rhm_load(
        p: *mut c_void,
        installed: c_int,
        filelists: c_int,
        bytes: *const u8,
        len: usize,
    ) -> c_int;
    fn rhm_end(p: *mut c_void) -> c_int;
    fn rhm_package(
        p: *mut c_void,
        id: c_int,
        name: *mut *const c_char,
        evr: *mut *const c_char,
        arch: *mut *const c_char,
    ) -> c_int;
    fn rhm_drop_package(p: *mut c_void, id: c_int);
    fn rhm_update(p: *mut c_void, id: c_int);
    fn rhm_install_target(p: *mut c_void, id: c_int);
    fn rhm_cmp(p: *mut c_void, a: c_int, b: c_int) -> c_int;
    fn rhm_cmp_evr(p: *mut c_void, id: c_int, evr: *const c_char) -> c_int;
    fn rhm_index(p: *mut c_void);
    fn rhm_unindex(p: *mut c_void);
    fn rhm_obsoleters(p: *mut c_void, locked_id: c_int, mask: *mut u8);
    fn rhm_shadowed(p: *mut c_void, name: *const c_char, mask: *mut u8);
    fn rhm_solve(p: *mut c_void, erase: c_int) -> c_int;
    fn rhm_rules(p: *mut c_void, problem: c_int) -> c_int;
    fn rhm_rule(p: *mut c_void, index: c_int, kind: *mut c_int) -> *const c_char;
    fn rhm_steps(p: *mut c_void) -> c_int;
    fn rhm_step(p: *mut c_void, index: c_int, id: *mut c_int) -> *const c_char;
}

unsafe fn copy_string(raw: *const c_char) -> Result<String, Error> {
    if raw.is_null() {
        return Err(Error::NativeResult);
    }
    // SAFETY: callers pass a current, NUL-terminated string owned by libsolv.
    unsafe { CStr::from_ptr(raw) }
        .to_str()
        .map(str::to_owned)
        .map_err(|_| Error::NativeResult)
}

pub(super) struct Pool(NonNull<c_void>);
impl Drop for Pool {
    fn drop(&mut self) {
        // SAFETY: this is the unique owner from rhm_new.
        unsafe { rhm_free(self.0.as_ptr()) }
    }
}

impl Pool {
    pub(super) fn new(arch: &str) -> Result<Self, Error> {
        let arch =
            CString::new(arch).map_err(|_| Error::Input("architecture contains NUL".into()))?;
        // SAFETY: libsolv interns arch during this call.
        NonNull::new(unsafe { rhm_new(arch.as_ptr()) })
            .map(Self)
            .ok_or(Error::NativeResult)
    }
    pub(super) fn load(&mut self, md: RpmMd<'_>, installed: bool) -> Result<(), Error> {
        for (filelists, bytes) in [(false, Some(md.primary)), (true, md.filelists)] {
            let Some(bytes) = bytes else { continue };
            if bytes.is_empty() || bytes.len() > 512 * 1024 * 1024 {
                return Err(Error::Input("XML outside 1 byte–512 MiB limit".into()));
            }
            crate::metadata::check_root(bytes, filelists)?;
            // SAFETY: rhm_load reads exactly this slice and closes its stream before returning.
            if unsafe {
                rhm_load(
                    self.0.as_ptr(),
                    installed.into(),
                    filelists.into(),
                    bytes.as_ptr(),
                    bytes.len(),
                )
            } != 0
            {
                return Err(Error::Input(format!(
                    "invalid {} RPM-MD",
                    if filelists { "filelists" } else { "primary" }
                )));
            }
        }
        Ok(())
    }
    pub(super) fn ids(&self) -> std::ops::Range<i32> {
        // SAFETY: live pool, IDs below 2 are internal sentinels.
        2..unsafe { rhm_end(self.0.as_ptr()) }
    }
    pub(super) fn package(&self, id: i32) -> Result<Option<(Nevra, bool)>, Error> {
        if !self.ids().contains(&id) {
            return Err(Error::NativeResult);
        }
        let (mut name, mut evr, mut arch) = (ptr::null(), ptr::null(), ptr::null());
        // SAFETY: all out pointers live for this call. Successful lookup returns interned strings.
        unsafe {
            let repo = rhm_package(self.0.as_ptr(), id, &mut name, &mut evr, &mut arch);
            if repo == 0 {
                return Ok(None);
            }
            let p = Nevra::from_parts(&copy_string(name)?, &copy_string(evr)?, &copy_string(arch)?)
                .ok_or_else(|| Error::Input("invalid NEVRA in RPM-MD".into()))?;
            Ok(Some((p, repo == 1)))
        }
    }
    pub(super) fn remove(&mut self, id: i32) {
        // SAFETY: called once for a live ID obtained by package(); IDs are not compacted.
        unsafe { rhm_drop_package(self.0.as_ptr(), id) }
    }
    pub(super) fn masks(
        &mut self,
        names: &BTreeSet<&str>,
        locked: &BTreeSet<i32>,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let count = self.ids().end as usize;
        let mut modular = vec![0; count];
        let mut obsoleters = vec![0; count];
        if names.is_empty() && locked.is_empty() {
            return Ok((modular, obsoleters));
        }
        // SAFETY: no package is added or removed while the provider index is in use.
        // Masks have one byte per possible package ID. Locked IDs came from this pool.
        unsafe { rhm_index(self.0.as_ptr()) };
        for name in names {
            let name = CString::new(*name)
                .map_err(|_| Error::Input("module package name contains NUL".into()))?;
            unsafe { rhm_shadowed(self.0.as_ptr(), name.as_ptr(), modular.as_mut_ptr()) };
        }
        for id in locked {
            unsafe { rhm_obsoleters(self.0.as_ptr(), *id, obsoleters.as_mut_ptr()) };
        }
        unsafe { rhm_unindex(self.0.as_ptr()) };
        Ok((modular, obsoleters))
    }
    pub(super) fn update(&mut self, id: i32) {
        // SAFETY: these jobs only use surviving IDs from the installed index.
        unsafe { rhm_update(self.0.as_ptr(), id) }
    }
    pub(super) fn install_target(&mut self, id: i32) {
        // SAFETY: the ID came from the filtered available index.
        unsafe { rhm_install_target(self.0.as_ptr(), id) }
    }
    pub(super) fn compare(&self, a: i32, b: i32) -> i32 {
        // SAFETY: both indices refer to retained packages in this pool.
        unsafe { rhm_cmp(self.0.as_ptr(), a, b) }
    }
    pub(super) fn compare_evr(&self, id: i32, evr: &CStr) -> i32 {
        // SAFETY: id is retained and evr is valid for the duration of the comparison.
        unsafe { rhm_cmp_evr(self.0.as_ptr(), id, evr.as_ptr()) }
    }
    pub(super) fn solve(self, erase: bool) -> Result<BTreeSet<Change>, Error> {
        let p = self.0.as_ptr();
        // SAFETY: consuming self prevents a second solve. C counts bound each index;
        // borrowed rule descriptions are copied before calling libsolv again.
        unsafe {
            let count = rhm_solve(p, erase.into());
            if count > 0 {
                let mut problems = Vec::new();
                for problem in 1..=count {
                    let mut rules = Vec::new();
                    for i in 0..rhm_rules(p, problem) {
                        let mut kind = 0;
                        let description = copy_string(rhm_rule(p, i, &mut kind))?;
                        rules.push(Rule { kind, description });
                    }
                    problems.push(rules);
                }
                return Err(Error::Conflict(problems));
            }
            let mut changes = BTreeSet::new();
            for i in 0..rhm_steps(p) {
                let mut id = 0;
                let kind = copy_string(rhm_step(p, i, &mut id))?;
                let (package, _) = self.package(id)?.ok_or(Error::NativeResult)?;
                if !changes.insert(Change { kind, package }) {
                    return Err(Error::NativeResult);
                }
            }
            Ok(changes)
        }
    }
}
