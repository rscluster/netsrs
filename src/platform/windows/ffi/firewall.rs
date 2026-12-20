// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::ffi::c_void;
use std::ptr;

use crate::error::Result;
use crate::model::{FirewallBackend, FirewallPolicy, FirewallRule, FirewallStatus};

use super::{Guid, Hresult, hresult_error, wide_null};

const COINIT_APARTMENTTHREADED: u32 = 0x2;
const CLSCTX_INPROC_SERVER: u32 = 0x1;
const RPC_E_CHANGED_MODE: u32 = 0x8001_0106;

const DISPATCH_PROPERTYGET: u16 = 2;
const LOCALE_USER_DEFAULT: u32 = 0x0400;

const VT_EMPTY: u16 = 0;
const VT_I2: u16 = 2;
const VT_I4: u16 = 3;
const VT_BSTR: u16 = 8;
const VT_DISPATCH: u16 = 9;
const VT_BOOL: u16 = 11;
const VT_UNKNOWN: u16 = 13;
const VT_UI4: u16 = 19;
const VT_INT: u16 = 22;
const VT_UINT: u16 = 23;

const CLSID_NET_FW_POLICY2: Guid = Guid {
    data1: 0xE2B3_C97F,
    data2: 0x6AE1,
    data3: 0x41AC,
    data4: [0x81, 0x7A, 0xF6, 0xF9, 0x21, 0x66, 0xD7, 0xDD],
};

const IID_INET_FW_POLICY2: Guid = Guid {
    data1: 0x9832_5047,
    data2: 0xC671,
    data3: 0x4174,
    data4: [0x8D, 0x81, 0xDE, 0xFC, 0xD3, 0xF0, 0x31, 0x86],
};

type Dispatch = *mut c_void;

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct Variant {
    vt: u16,
    reserved1: u16,
    reserved2: u16,
    reserved3: u16,
    data: [u64; 2],
}

impl Variant {
    const fn empty() -> Self {
        Self {
            vt: VT_EMPTY,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            data: [0, 0],
        }
    }

    fn i4(value: i32) -> Self {
        let mut variant = Self::empty();
        variant.vt = VT_I4;
        variant.data[0] = value as i64 as u64;
        variant
    }
}

#[repr(C)]
struct DispParams {
    rgvarg: *mut Variant,
    rgdispid_named_args: *mut i32,
    c_args: u32,
    c_named_args: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> Hresult,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
#[allow(dead_code)]
struct IDispatchVtbl {
    base: IUnknownVtbl,
    get_type_info_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> Hresult,
    get_type_info: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> Hresult,
    get_ids_of_names: unsafe extern "system" fn(
        *mut c_void,
        *const Guid,
        *const *const u16,
        u32,
        u32,
        *mut i32,
    ) -> Hresult,
    invoke: unsafe extern "system" fn(
        *mut c_void,
        i32,
        *const Guid,
        u32,
        u16,
        *mut DispParams,
        *mut Variant,
        *mut c_void,
        *mut u32,
    ) -> Hresult,
}

#[repr(C)]
#[allow(dead_code)]
struct IEnumVariantVtbl {
    base: IUnknownVtbl,
    next: unsafe extern "system" fn(*mut c_void, u32, *mut Variant, *mut u32) -> Hresult,
    skip: unsafe extern "system" fn(*mut c_void, u32) -> Hresult,
    reset: unsafe extern "system" fn(*mut c_void) -> Hresult,
    clone: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> Hresult,
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> Hresult;
    fn CoUninitialize();
    fn CoCreateInstance(
        clsid: *const Guid,
        outer: *mut c_void,
        clsctx: u32,
        iid: *const Guid,
        out: *mut *mut c_void,
    ) -> Hresult;
}

#[link(name = "oleaut32")]
unsafe extern "system" {
    fn VariantClear(variant: *mut Variant) -> Hresult;
    fn SysStringLen(bstr: *mut u16) -> u32;
}

struct ComGuard {
    uninitialize: bool,
}

impl ComGuard {
    fn init() -> Result<Self> {
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED) };
        if hr >= 0 {
            Ok(Self { uninitialize: true })
        } else if hr as u32 == RPC_E_CHANGED_MODE {
            Ok(Self {
                uninitialize: false,
            })
        } else {
            Err(hresult_error("CoInitializeEx", hr))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.uninitialize {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct ComPtr(*mut c_void);

impl ComPtr {
    fn new(pointer: *mut c_void) -> Self {
        Self(pointer)
    }

    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                release(self.0);
            }
        }
    }
}

unsafe fn vtable<T>(object: *mut c_void) -> *const T {
    unsafe { *(object as *const *const T) }
}

unsafe fn release(object: *mut c_void) {
    if object.is_null() {
        return;
    }
    let table = unsafe { vtable::<IUnknownVtbl>(object) };
    unsafe {
        ((*table).release)(object);
    }
}

fn clear_variant(variant: &mut Variant) {
    if variant.vt != VT_EMPTY {
        unsafe {
            VariantClear(variant as *mut Variant);
        }
        variant.vt = VT_EMPTY;
    }
}

fn co_create(clsid: &Guid, iid: &Guid) -> Result<ComPtr> {
    let mut raw: *mut c_void = ptr::null_mut();
    let hr =
        unsafe { CoCreateInstance(clsid, ptr::null_mut(), CLSCTX_INPROC_SERVER, iid, &mut raw) };
    if hr < 0 || raw.is_null() {
        return Err(hresult_error("CoCreateInstance(NetFwPolicy2)", hr));
    }
    Ok(ComPtr::new(raw))
}

fn disp_id(dispatch: Dispatch, name: &str) -> Result<i32> {
    let wide = wide_null(name);
    let names = [wide.as_ptr()];
    let mut id: i32 = 0;
    let iid_null = Guid::zero();
    let table = unsafe { vtable::<IDispatchVtbl>(dispatch) };
    let hr = unsafe {
        ((*table).get_ids_of_names)(
            dispatch,
            &iid_null,
            names.as_ptr(),
            1,
            LOCALE_USER_DEFAULT,
            &mut id,
        )
    };
    if hr < 0 {
        return Err(hresult_error(&format!("GetIDsOfNames({name})"), hr));
    }
    Ok(id)
}

fn invoke_get(dispatch: Dispatch, name: &str, args: &mut [Variant]) -> Result<Variant> {
    let id = disp_id(dispatch, name)?;
    let mut params = DispParams {
        rgvarg: if args.is_empty() {
            ptr::null_mut()
        } else {
            args.as_mut_ptr()
        },
        rgdispid_named_args: ptr::null_mut(),
        c_args: args.len() as u32,
        c_named_args: 0,
    };
    let mut result = Variant::empty();
    let iid_null = Guid::zero();
    let table = unsafe { vtable::<IDispatchVtbl>(dispatch) };
    let hr = unsafe {
        ((*table).invoke)(
            dispatch,
            id,
            &iid_null,
            LOCALE_USER_DEFAULT,
            DISPATCH_PROPERTYGET,
            &mut params,
            &mut result,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if hr < 0 {
        clear_variant(&mut result);
        return Err(hresult_error(&format!("Invoke({name})"), hr));
    }
    Ok(result)
}

fn variant_string(variant: &Variant) -> Option<String> {
    if variant.vt != VT_BSTR {
        return None;
    }
    let bstr = variant.data[0] as *mut u16;
    if bstr.is_null() {
        return None;
    }
    let length = unsafe { SysStringLen(bstr) } as usize;
    let slice = unsafe { std::slice::from_raw_parts(bstr, length) };
    Some(String::from_utf16_lossy(slice))
}

fn variant_i32(variant: &Variant) -> Option<i32> {
    match variant.vt {
        VT_I4 | VT_INT | VT_UI4 | VT_UINT => Some(variant.data[0] as u32 as i32),
        VT_I2 => Some(variant.data[0] as u16 as i16 as i32),
        VT_BOOL => Some(if (variant.data[0] as u16 as i16) != 0 {
            1
        } else {
            0
        }),
        _ => None,
    }
}

fn variant_bool(variant: &Variant) -> Option<bool> {
    match variant.vt {
        VT_BOOL => Some((variant.data[0] as u16 as i16) != 0),
        VT_I4 | VT_INT => Some((variant.data[0] as u32) != 0),
        _ => None,
    }
}

fn take_dispatch(variant: &mut Variant) -> *mut c_void {
    if variant.vt == VT_DISPATCH || variant.vt == VT_UNKNOWN {
        let pointer = variant.data[0] as *mut c_void;
        variant.vt = VT_EMPTY;
        pointer
    } else {
        ptr::null_mut()
    }
}

fn get_string_property(dispatch: Dispatch, name: &str) -> Option<String> {
    let mut variant = invoke_get(dispatch, name, &mut []).ok()?;
    let value = variant_string(&variant);
    clear_variant(&mut variant);
    value
}

fn get_i32_property(dispatch: Dispatch, name: &str) -> Option<i32> {
    let mut variant = invoke_get(dispatch, name, &mut []).ok()?;
    let value = variant_i32(&variant);
    clear_variant(&mut variant);
    value
}

fn get_bool_property(dispatch: Dispatch, name: &str) -> Option<bool> {
    let mut variant = invoke_get(dispatch, name, &mut []).ok()?;
    let value = variant_bool(&variant);
    clear_variant(&mut variant);
    value
}

fn get_profile_action(dispatch: Dispatch, name: &str, profile: i32) -> Option<String> {
    let mut args = [Variant::i4(profile)];
    let mut variant = invoke_get(dispatch, name, &mut args).ok()?;
    let value = variant_i32(&variant);
    clear_variant(&mut variant);
    match value {
        Some(0) => Some("block".to_string()),
        Some(1) => Some("allow".to_string()),
        _ => None,
    }
}

fn profile_text(mask: i32) -> String {
    let bits = mask as u32;
    if bits == 0 || bits == 0x7fff_ffff || bits == 0xffff_ffff {
        return "any".to_string();
    }
    let mut parts = Vec::new();
    if bits & 1 != 0 {
        parts.push("domain");
    }
    if bits & 2 != 0 {
        parts.push("private");
    }
    if bits & 4 != 0 {
        parts.push("public");
    }
    if parts.is_empty() {
        "any".to_string()
    } else {
        parts.join(", ")
    }
}

fn read_rule(rule: Dispatch) -> FirewallRule {
    let name = get_string_property(rule, "Name").unwrap_or_default();
    let enabled = get_bool_property(rule, "Enabled").unwrap_or(true);
    let description = if enabled {
        name
    } else {
        format!("{name} [disabled]")
    };
    let table = get_i32_property(rule, "Profiles")
        .map(profile_text)
        .unwrap_or_else(|| "any".to_string());
    let chain = get_i32_property(rule, "Direction")
        .map(|value| match value {
            1 => "inbound".to_string(),
            2 => "outbound".to_string(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let action = get_i32_property(rule, "Action").and_then(|value| match value {
        0 => Some("block".to_string()),
        1 => Some("allow".to_string()),
        _ => None,
    });
    FirewallRule {
        table,
        chain,
        action,
        description,
    }
}

fn collect_rules(rules: Dispatch, status: &mut FirewallStatus) {
    let Ok(mut enum_variant) = invoke_get(rules, "_NewEnum", &mut []) else {
        return;
    };
    let enum_pointer = take_dispatch(&mut enum_variant);
    clear_variant(&mut enum_variant);
    if enum_pointer.is_null() {
        return;
    }
    let enumerator = ComPtr::new(enum_pointer);
    let mut batch = [Variant::empty(); 32];
    loop {
        let mut fetched: u32 = 0;
        let table = unsafe { vtable::<IEnumVariantVtbl>(enumerator.as_ptr()) };
        let hr = unsafe {
            ((*table).next)(
                enumerator.as_ptr(),
                batch.len() as u32,
                batch.as_mut_ptr(),
                &mut fetched,
            )
        };
        if hr < 0 || fetched == 0 {
            break;
        }
        let count = (fetched as usize).min(batch.len());
        for variant in batch.iter_mut().take(count) {
            let rule_pointer = take_dispatch(variant);
            if !rule_pointer.is_null() {
                let rule = ComPtr::new(rule_pointer);
                status.rules.push(read_rule(rule.as_ptr()));
            }
            clear_variant(variant);
        }
        if count < batch.len() {
            break;
        }
    }
}

pub(crate) fn collect_firewall(include_rules: bool) -> Result<FirewallStatus> {
    let _com = ComGuard::init()?;
    let policy = co_create(&CLSID_NET_FW_POLICY2, &IID_INET_FW_POLICY2)?;
    let mut status = FirewallStatus {
        backend: FirewallBackend::WindowsFirewall,
        ..FirewallStatus::default()
    };

    for (name, profile) in [("domain", 1i32), ("private", 2i32), ("public", 4i32)] {
        let inbound = get_profile_action(policy.as_ptr(), "DefaultInboundAction", profile);
        let outbound = get_profile_action(policy.as_ptr(), "DefaultOutboundAction", profile);
        if let (Some(inbound), Some(outbound)) = (inbound, outbound) {
            status.policies.push(FirewallPolicy {
                table: name.to_string(),
                chain: "inbound".to_string(),
                verdict: inbound,
            });
            status.policies.push(FirewallPolicy {
                table: name.to_string(),
                chain: "outbound".to_string(),
                verdict: outbound,
            });
        }
    }
    status.readable = !status.policies.is_empty();
    if !status.readable {
        status.note = Some("windows firewall profiles are not readable".to_string());
    }

    if let Ok(mut rules_variant) = invoke_get(policy.as_ptr(), "Rules", &mut []) {
        let rules_pointer = take_dispatch(&mut rules_variant);
        clear_variant(&mut rules_variant);
        if !rules_pointer.is_null() {
            let rules = ComPtr::new(rules_pointer);
            let count = get_i32_property(rules.as_ptr(), "Count")
                .unwrap_or(0)
                .max(0) as usize;
            if include_rules {
                collect_rules(rules.as_ptr(), &mut status);
            }
            status.rule_count = count.max(status.rules.len());
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variant_and_dispatch_params_match_windows_sdk_x64() {
        if cfg!(target_pointer_width = "64") {
            assert_eq!(std::mem::size_of::<Variant>(), 24);
            assert_eq!(std::mem::size_of::<DispParams>(), 24);
            assert_eq!(std::mem::size_of::<Guid>(), 16);
            assert_eq!(
                std::mem::offset_of!(IDispatchVtbl, invoke),
                6 * std::mem::size_of::<usize>()
            );
            assert_eq!(
                std::mem::offset_of!(IEnumVariantVtbl, next),
                3 * std::mem::size_of::<usize>()
            );
        }
    }

    #[test]
    fn maps_profile_masks_to_powershell_names() {
        assert_eq!(profile_text(0x7fff_ffff), "any");
        assert_eq!(profile_text(0), "any");
        assert_eq!(profile_text(1), "domain");
        assert_eq!(profile_text(3), "domain, private");
        assert_eq!(profile_text(7), "domain, private, public");
    }
}
