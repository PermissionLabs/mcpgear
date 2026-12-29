//! macOS keychain implementation of [`TokenVault`].

use crate::token_store::{TokenVault, VaultError};
use std::ffi::{CString, c_char, c_void};
use std::path::Path;
use std::sync::Mutex;
use zeroize::Zeroizing;

const SERVICE: &str = "io.permissionlabs.mcpgear.oauth";

const ERR_AUTH_FAILED: i32 = -25293;
const ERR_ITEM_NOT_FOUND: i32 = -25300;
const ERR_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_INTERACTION_REQUIRED: i32 = -25315;
const ERR_USER_CANCELED: i32 = -128;
const STATUS_UNLOCKED: u32 = 1;

const CS_VALID: u32 = 0x1;
const CS_RUNTIME: u32 = 0x10000;

unsafe extern "C" {
    fn mcpgear_code_signing_flags() -> u32;
    fn mcpgear_has_restrict_section() -> i32;
    fn mcpgear_kc_allow_interaction(allowed: i32) -> i32;
    fn mcpgear_kc_status(path: *const c_char, status: *mut u32) -> i32;
    fn mcpgear_kc_free(data: *mut c_void, len: usize);
    fn mcpgear_kc_list(
        path: *const c_char,
        service: *const c_char,
        out: *mut *mut c_void,
        out_len: *mut usize,
    ) -> i32;
    fn mcpgear_kc_read(
        path: *const c_char,
        service: *const c_char,
        account: *const c_char,
        out: *mut *mut c_void,
        out_len: *mut usize,
    ) -> i32;
    fn mcpgear_kc_create(
        path: *const c_char,
        service: *const c_char,
        account: *const c_char,
        data: *const c_void,
        len: usize,
    ) -> i32;
    fn mcpgear_kc_delete(
        path: *const c_char,
        service: *const c_char,
        account: *const c_char,
    ) -> i32;
}

/// How well this running binary resists another process loading code into it. The keychain trusts
/// the binary, so code loaded into it can read the tokens without a prompt.
pub fn binary_protection() -> &'static str {
    let flags = unsafe { mcpgear_code_signing_flags() };
    if flags & CS_VALID == 0 {
        "unsigned"
    } else if flags & CS_RUNTIME != 0 {
        "hardened_runtime"
    } else if unsafe { mcpgear_has_restrict_section() } != 0 {
        "library_injection_blocked"
    } else {
        "none"
    }
}

/// Dialogs are switched per process, so every call that may change or depend on the switch holds
/// this lock.
static INTERACTION: Mutex<()> = Mutex::new(());

pub struct MacKeychain {
    /// `None` means the user's default (login) keychain.
    path: Option<CString>,
}

impl MacKeychain {
    pub fn login() -> Self {
        Self { path: None }
    }

    /// Uses one specific keychain file. Tests pass a temporary keychain.
    pub fn at_path(path: &Path) -> Result<Self, VaultError> {
        use std::os::unix::ffi::OsStrExt;
        CString::new(path.as_os_str().as_bytes())
            .map(|p| Self { path: Some(p) })
            .map_err(|_| VaultError::Unavailable("invalid keychain path".into()))
    }

    fn path_ptr(&self) -> *const c_char {
        self.path.as_ref().map_or(std::ptr::null(), |p| p.as_ptr())
    }

    fn check(&self, rc: i32) -> Result<(), VaultError> {
        match rc {
            0 => Ok(()),
            ERR_ITEM_NOT_FOUND => Err(VaultError::NotFound),
            // macOS answers "auth failed" both for a locked keychain and for a program that the
            // item does not trust. Only the lock state tells them apart.
            ERR_AUTH_FAILED
            | ERR_INTERACTION_NOT_ALLOWED
            | ERR_INTERACTION_REQUIRED
            | ERR_USER_CANCELED => {
                let mut status = 0;
                let rc = unsafe { mcpgear_kc_status(self.path_ptr(), &mut status) };
                if rc == 0 && status & STATUS_UNLOCKED != 0 {
                    Err(VaultError::NeedsApproval)
                } else {
                    Err(VaultError::Locked)
                }
            }
            other => Err(VaultError::Unavailable(format!("OSStatus {other}"))),
        }
    }

    fn with_interaction<T>(
        &self,
        allowed: bool,
        f: impl FnOnce() -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        let _guard = INTERACTION.lock().unwrap_or_else(|e| e.into_inner());
        let set = |on: bool| unsafe { mcpgear_kc_allow_interaction(i32::from(on)) };
        self.check(set(allowed))?;
        let out = f();
        if allowed {
            self.check(set(false))?;
        }
        out
    }

    fn read_raw(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let (service, account) = (cstr(SERVICE)?, cstr(account)?);
        let (mut data, mut len) = (std::ptr::null_mut(), 0usize);
        let rc = unsafe {
            mcpgear_kc_read(
                self.path_ptr(),
                service.as_ptr(),
                account.as_ptr(),
                &mut data,
                &mut len,
            )
        };
        let bytes = take_buffer(data, len);
        self.check(rc)?;
        Ok(bytes)
    }
}

fn cstr(s: &str) -> Result<CString, VaultError> {
    CString::new(s).map_err(|_| VaultError::Unavailable("invalid keychain item name".into()))
}

fn take_buffer(data: *mut c_void, len: usize) -> Zeroizing<Vec<u8>> {
    if data.is_null() {
        return Zeroizing::new(Vec::new());
    }
    let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) }.to_vec();
    unsafe { mcpgear_kc_free(data, len) };
    Zeroizing::new(bytes)
}

impl TokenVault for MacKeychain {
    fn check_writable(&self) -> Result<(), VaultError> {
        let mut status = 0;
        let rc = unsafe { mcpgear_kc_status(self.path_ptr(), &mut status) };
        self.check(rc)?;
        if status & STATUS_UNLOCKED == 0 {
            return Err(VaultError::Locked);
        }
        Ok(())
    }

    fn list(&self) -> Result<Vec<String>, VaultError> {
        self.with_interaction(false, || {
            let service = cstr(SERVICE)?;
            let (mut data, mut len) = (std::ptr::null_mut(), 0usize);
            let rc =
                unsafe { mcpgear_kc_list(self.path_ptr(), service.as_ptr(), &mut data, &mut len) };
            let bytes = take_buffer(data, len);
            self.check(rc)?;
            Ok(String::from_utf8_lossy(&bytes)
                .lines()
                .map(str::to_string)
                .collect())
        })
    }

    fn read(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.with_interaction(false, || self.read_raw(account))
    }

    fn read_with_prompt(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.with_interaction(true, || self.read_raw(account))
    }

    fn create(&self, account: &str, data: &[u8]) -> Result<(), VaultError> {
        self.with_interaction(false, || {
            let (service, account) = (cstr(SERVICE)?, cstr(account)?);
            self.check(unsafe {
                mcpgear_kc_create(
                    self.path_ptr(),
                    service.as_ptr(),
                    account.as_ptr(),
                    data.as_ptr().cast(),
                    data.len(),
                )
            })
        })
    }

    fn delete(&self, account: &str) -> Result<(), VaultError> {
        self.with_interaction(false, || {
            let (service, account) = (cstr(SERVICE)?, cstr(account)?);
            self.check(unsafe {
                mcpgear_kc_delete(self.path_ptr(), service.as_ptr(), account.as_ptr())
            })
        })
    }
}
