#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
#[cfg(not(windows))]
pub fn main() {
    eprintln!("cfss-gui is a native Windows (Win32/GDI) executable.");
}

#[cfg(windows)]
mod win_impl {
    use cfss_client::BrokerClient;
    use cfss_core::{BoxId, Policy};
    use std::ffi::OsStr;
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use std::process::Command;
    use std::ptr::{null, null_mut};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const CLR_BG: u32 = 0x00130E0A;
    const CLR_SURFACE: u32 = 0x001D1510;
    const CLR_SURFACE_HI: u32 = 0x00261C15;
    const CLR_INPUT_BG: u32 = 0x0017110D;
    const CLR_INPUT_FOCUS: u32 = 0x002C2018;
    const CLR_BTN_IDLE: u32 = 0x00221913;
    const CLR_BTN_HOVER: u32 = 0x0033251C;
    const CLR_BTN_ACTIVE: u32 = 0x00463225;
    const CLR_BORDER: u32 = 0x0045372B;
    const CLR_CYAN: u32 = 0x00F8BD38;
    const CLR_CYAN_SOFT: u32 = 0x00FCD37D;
    const CLR_EMERALD: u32 = 0x005EC522;
    const CLR_AMBER: u32 = 0x00159EF5;
    const CLR_CORAL: u32 = 0x004444EF;
    const CLR_TEXT: u32 = 0x00F9F6F2;
    const CLR_MUTED: u32 = 0x00A89D91;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum FieldId {
        BoxName,
        PolicyId,
        StagingToken,
        ContentHash,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum ControlId {
        TabOverview,
        TabBoxes,
        TabPolicy,
        CreateBox,
        AutoName,
        BoxDetails,
        PrevBox,
        NextBox,
        ResetBox,
        PurgeBox,
        ValidatePolicy,
        StageExecCheck,
        PasteField,
        ClearField,
        Refresh,
        FieldBoxName,
        FieldPolicyId,
        FieldStagingToken,
        FieldContentHash,
        SelectBoxRow(usize),
    }

    #[derive(Clone, Copy)]
    struct HitRect {
        id: ControlId,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
    }

    impl HitRect {
        fn contains(&self, px: i32, py: i32) -> bool {
            px >= self.x && px <= (self.x + self.w) && py >= self.y && py <= (self.y + self.h)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ActiveTab {
        Overview,
        Boxes,
        Policy,
    }

    #[derive(Clone)]
    struct GuiState {
        tab: ActiveTab,
        broker_online: bool,
        broker_short: String,
        ops_summary: Vec<String>,
        boxes: Vec<String>,
        selected_idx: usize,
        box_details_line: String,
        box_input: String,
        policy_id: String,
        staging_token_input: String,
        content_hash_input: String,
        focused_field: Option<FieldId>,
        policy_hash: String,
        unsupported_count: usize,
        policy_note: String,
        action_banner: String,
        action_ok: bool,
        synced_utc: String,
        box_counter: u32,
        hovered: Option<ControlId>,
        pressed: Option<ControlId>,
    }

    impl Default for GuiState {
        fn default() -> Self {
            Self {
                tab: ActiveTab::Overview,
                broker_online: false,
                broker_short: "Pending broker check".into(),
                ops_summary: Vec::new(),
                boxes: Vec::new(),
                selected_idx: 0,
                box_details_line: "Select or enter a box and click Details.".into(),
                box_input: "cfss-box-1".into(),
                policy_id: "strict-exe-untrusted-v1".into(),
                staging_token_input: String::new(),
                content_hash_input: String::new(),
                focused_field: Some(FieldId::BoxName),
                policy_hash: "pending".into(),
                unsupported_count: 0,
                policy_note: "Default-deny active".into(),
                action_banner:
                    "Ready — click any field, use Paste/Clear/Auto Name, or press a button".into(),
                action_ok: true,
                synced_utc: "Synced: --:--:-- UTC".into(),
                box_counter: 2,
                hovered: None,
                pressed: None,
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(once(0)).collect()
    }

    fn utc_now_label() -> String {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let day = secs % 86400;
        format!(
            "Synced: {:02}:{:02}:{:02} UTC",
            day / 3600,
            (day % 3600) / 60,
            day % 60
        )
    }

    fn read_clipboard_text() -> Option<String> {
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $t = Get-Clipboard -Raw; if ($t) { $t.Trim() }",
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    fn target_box_id(st: &GuiState) -> Option<String> {
        if let Some(b) = st.boxes.get(st.selected_idx) {
            return Some(b.clone());
        }
        let trimmed = st.box_input.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(BoxId::named(trimmed).as_str().to_string())
        }
    }

    fn active_field_mut(st: &mut GuiState) -> Option<&mut String> {
        match st.focused_field? {
            FieldId::BoxName => Some(&mut st.box_input),
            FieldId::PolicyId => Some(&mut st.policy_id),
            FieldId::StagingToken => Some(&mut st.staging_token_input),
            FieldId::ContentHash => Some(&mut st.content_hash_input),
        }
    }

    fn cycle_focus(st: &mut GuiState) {
        st.focused_field = Some(match st.focused_field {
            None | Some(FieldId::ContentHash) => FieldId::BoxName,
            Some(FieldId::BoxName) => FieldId::PolicyId,
            Some(FieldId::PolicyId) => FieldId::StagingToken,
            Some(FieldId::StagingToken) => FieldId::ContentHash,
        });
    }

    fn push_char_to_focused(st: &mut GuiState, ch: char) {
        if ch == '\t' {
            cycle_focus(st);
            return;
        }
        if ch.is_control() {
            return;
        }
        if let Some(buf) = active_field_mut(st) {
            if buf.len() < 96 {
                buf.push(ch);
            }
        }
    }

    fn backspace_focused(st: &mut GuiState) {
        if let Some(buf) = active_field_mut(st) {
            buf.pop();
        }
    }

    fn paste_into_focused(st: &mut GuiState) {
        if st.focused_field.is_none() {
            st.focused_field = Some(FieldId::BoxName);
        }
        match read_clipboard_text() {
            Some(clip) => {
                let cleaned: String = clip.chars().filter(|c| !c.is_control()).take(96).collect();
                if let Some(buf) = active_field_mut(st) {
                    *buf = cleaned.clone();
                    st.action_ok = true;
                    st.action_banner = format!("Pasted into active field: {cleaned}");
                }
            }
            None => {
                st.action_ok = false;
                st.action_banner = "Clipboard is empty or has no text".into();
            }
        }
    }

    fn clear_focused(st: &mut GuiState) {
        if let Some(buf) = active_field_mut(st) {
            buf.clear();
            st.action_ok = true;
            st.action_banner = "Cleared active input field".into();
        }
    }

    fn refresh_all(st: &mut GuiState) {
        match BrokerClient::connect() {
            Ok(mut client) => {
                st.broker_online = true;
                match client.get_broker_status() {
                    Ok(s) => {
                        st.broker_short = format!(
                            "v{} | proto {} | ok={}",
                            s.broker_version, s.protocol_version, s.service_ok
                        );
                        st.ops_summary = s
                            .operations
                            .iter()
                            .map(|entry| format!("{entry:?}"))
                            .collect();
                    }
                    Err(_) => {
                        st.broker_short = "Authenticated pipe ready".into();
                        st.ops_summary.clear();
                    }
                }

                match client.list_boxes() {
                    Ok(list) => {
                        st.boxes = list;
                        if st.selected_idx >= st.boxes.len() {
                            st.selected_idx = 0;
                        }
                        st.action_banner =
                            format!("Synced with CFSSBroker ({} box(es))", st.boxes.len());
                        st.action_ok = true;
                    }
                    Err(e) => {
                        st.boxes.clear();
                        st.selected_idx = 0;
                        st.action_banner = format!("List boxes error: {e}");
                        st.action_ok = false;
                    }
                }
            }
            Err(e) => {
                st.broker_online = false;
                st.boxes.clear();
                st.ops_summary.clear();
                st.selected_idx = 0;
                st.broker_short = format!("Offline ({e})");
                st.action_banner = format!("Broker unreachable: {e}");
                st.action_ok = false;
            }
        }

        match std::fs::read_to_string("policies\\strict-exe.yaml") {
            Ok(raw) => match Policy::from_yaml(&raw) {
                Ok(pol) => {
                    st.unsupported_count = pol.unsupported_by_current_runner().len();
                    st.policy_hash = pol.hash();
                    if st.policy_id.trim().is_empty() {
                        st.policy_id = pol.policy_id;
                    }
                    st.policy_note = format!("{} unsupported (fail-closed)", st.unsupported_count);
                }
                Err(e) => {
                    st.policy_hash = "unavailable".into();
                    st.policy_note = format!("Parse err: {e}");
                }
            },
            Err(e) => {
                st.policy_hash = "unavailable".into();
                st.policy_note = format!("Read err: {e}");
            }
        }

        st.synced_utc = utc_now_label();
    }

    fn execute_control(st: &mut GuiState, id: ControlId) {
        match id {
            ControlId::FieldBoxName => {
                st.focused_field = Some(FieldId::BoxName);
                return;
            }
            ControlId::FieldPolicyId => {
                st.focused_field = Some(FieldId::PolicyId);
                return;
            }
            ControlId::FieldStagingToken => {
                st.focused_field = Some(FieldId::StagingToken);
                return;
            }
            ControlId::FieldContentHash => {
                st.focused_field = Some(FieldId::ContentHash);
                return;
            }
            ControlId::PasteField => {
                paste_into_focused(st);
            }
            ControlId::ClearField => {
                clear_focused(st);
            }
            ControlId::AutoName => {
                let n = format!("cfss-box-{}", st.box_counter);
                st.box_counter += 1;
                st.box_input = n.clone();
                st.focused_field = Some(FieldId::BoxName);
                st.action_ok = true;
                st.action_banner = format!("Generated box name: {n}");
            }
            ControlId::SelectBoxRow(idx) => {
                if idx < st.boxes.len() {
                    st.selected_idx = idx;
                    st.action_banner = format!("Selected box: {}", st.boxes[idx]);
                    st.action_ok = true;
                }
            }
            ControlId::TabOverview => st.tab = ActiveTab::Overview,
            ControlId::TabBoxes => st.tab = ActiveTab::Boxes,
            ControlId::TabPolicy => st.tab = ActiveTab::Policy,
            ControlId::Refresh => refresh_all(st),
            ControlId::PrevBox => {
                if !st.boxes.is_empty() {
                    if st.selected_idx == 0 {
                        st.selected_idx = st.boxes.len() - 1;
                    } else {
                        st.selected_idx -= 1;
                    }
                    st.action_banner = format!("Selected: {}", st.boxes[st.selected_idx]);
                    st.action_ok = true;
                } else {
                    st.action_banner = "No boxes available to select".into();
                    st.action_ok = false;
                }
            }
            ControlId::NextBox => {
                if !st.boxes.is_empty() {
                    st.selected_idx = (st.selected_idx + 1) % st.boxes.len();
                    st.action_banner = format!("Selected: {}", st.boxes[st.selected_idx]);
                    st.action_ok = true;
                } else {
                    st.action_banner = "No boxes available to select".into();
                    st.action_ok = false;
                }
            }
            ControlId::CreateBox => {
                let raw_name = st.box_input.trim().to_string();
                let name = if raw_name.is_empty() {
                    let n = format!("cfss-box-{}", st.box_counter);
                    st.box_counter += 1;
                    st.box_input = n.clone();
                    n
                } else {
                    raw_name
                };
                let box_id = BoxId::named(&name).as_str().to_string();
                let pol_id = if st.policy_id.trim().is_empty() {
                    "strict-exe-untrusted-v1".to_string()
                } else {
                    st.policy_id.trim().to_string()
                };

                match BrokerClient::connect() {
                    Ok(mut client) => match client.create_box(box_id.clone(), pol_id) {
                        Ok(()) => {
                            st.action_ok = true;
                            st.action_banner = format!("Created box {box_id}");
                            refresh_all(st);
                            if let Some(pos) = st.boxes.iter().position(|b| b == &box_id) {
                                st.selected_idx = pos;
                            }
                        }
                        Err(e) => {
                            st.action_ok = false;
                            st.action_banner = format!("Create failed: {e}");
                        }
                    },
                    Err(e) => {
                        st.action_ok = false;
                        st.action_banner = format!("Broker offline: {e}");
                    }
                }
            }
            ControlId::BoxDetails => {
                let Some(bid) = target_box_id(st) else {
                    st.action_ok = false;
                    st.action_banner = "Enter or select a box first".into();
                    return;
                };
                match BrokerClient::connect() {
                    Ok(mut client) => match client.get_box_details(bid.clone()) {
                        Ok(det) => {
                            st.box_details_line = format!(
                                "Box {} | exists={} | hash={}",
                                det.box_id, det.exists, det.policy_hash
                            );
                            st.action_ok = true;
                            st.action_banner = format!("Details loaded for {bid}");
                        }
                        Err(e) => {
                            st.action_ok = false;
                            st.action_banner = format!("Details error: {e}");
                        }
                    },
                    Err(e) => {
                        st.action_ok = false;
                        st.action_banner = format!("Broker offline: {e}");
                    }
                }
            }
            ControlId::ResetBox => {
                let Some(bid) = target_box_id(st) else {
                    st.action_ok = false;
                    st.action_banner = "No box selected to reset".into();
                    return;
                };
                match BrokerClient::connect() {
                    Ok(mut client) => match client.reset_box(bid.clone()) {
                        Ok(()) => {
                            st.action_ok = true;
                            st.action_banner = format!("Reset box {bid}");
                            refresh_all(st);
                        }
                        Err(e) => {
                            st.action_ok = false;
                            st.action_banner = format!("Reset failed: {e}");
                        }
                    },
                    Err(e) => {
                        st.action_ok = false;
                        st.action_banner = format!("Broker offline: {e}");
                    }
                }
            }
            ControlId::PurgeBox => {
                let Some(bid) = target_box_id(st) else {
                    st.action_ok = false;
                    st.action_banner = "No box selected to purge".into();
                    return;
                };
                match BrokerClient::connect() {
                    Ok(mut client) => match client.purge_box(bid.clone()) {
                        Ok(()) => {
                            st.action_ok = true;
                            st.action_banner = format!("Purged box {bid}");
                            refresh_all(st);
                        }
                        Err(e) => {
                            st.action_ok = false;
                            st.action_banner = format!("Purge failed: {e}");
                        }
                    },
                    Err(e) => {
                        st.action_ok = false;
                        st.action_banner = format!("Broker offline: {e}");
                    }
                }
            }
            ControlId::ValidatePolicy => {
                let pol_id = st.policy_id.trim().to_string();
                match BrokerClient::connect() {
                    Ok(mut client) => match client.validate_policy(pol_id.clone()) {
                        Ok(()) => {
                            st.action_ok = true;
                            st.action_banner = format!("Validated policy {pol_id}");
                        }
                        Err(e) => {
                            st.action_ok = false;
                            st.action_banner = format!("ValidatePolicy (Disabled): {e}");
                        }
                    },
                    Err(e) => {
                        st.action_ok = false;
                        st.action_banner = format!("Broker offline: {e}");
                    }
                }
            }
            ControlId::StageExecCheck => {
                let bid = target_box_id(st).unwrap_or_else(|| "<box_id>".into());
                let tok = st.staging_token_input.trim();
                let hsh = st.content_hash_input.trim();
                if tok.is_empty() || hsh.is_empty() {
                    st.action_ok = false;
                    st.action_banner = format!(
                        "StageInput/Exec (NotImplemented): fill staging_token + SHA-256 hash for {bid}"
                    );
                } else {
                    st.action_ok = true;
                    st.action_banner = format!(
                        "Prepared payload (broker ops NotImplemented): box={bid} policy={} token={tok}",
                        st.policy_id.trim()
                    );
                }
            }
        }
        st.synced_utc = utc_now_label();
    }

    unsafe fn make_font(height: i32, weight: i32, face: &str) -> HFONT {
        let wface = wide(face);
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET.into(),
            OUT_DEFAULT_PRECIS.into(),
            CLIP_DEFAULT_PRECIS.into(),
            CLEARTYPE_QUALITY.into(),
            (DEFAULT_PITCH | FF_DONTCARE) as u32,
            wface.as_ptr(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn draw_clipped(
        hdc: HDC,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        s: &str,
        color: u32,
        align: u32,
    ) {
        SetTextColor(hdc, color);
        let mut rect = RECT {
            left: x,
            top: y,
            right: x + w.max(8),
            bottom: y + h.max(8),
        };
        let mut wtext = wide(s);
        let len = wtext.len().saturating_sub(1) as i32;
        DrawTextW(
            hdc,
            wtext.as_mut_ptr(),
            len,
            &mut rect,
            DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX | DT_VCENTER | align,
        );
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn draw_card(
        hdc: HDC,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        fill: u32,
        border: u32,
        top_accent: Option<u32>,
    ) {
        let br = CreateSolidBrush(fill);
        let pen = CreatePen(PS_SOLID, 1, border);
        let obr = SelectObject(hdc, br as *mut _);
        let open = SelectObject(hdc, pen as *mut _);

        Rectangle(hdc, x, y, x + w, y + h);

        if let Some(ac) = top_accent {
            let apen = CreatePen(PS_SOLID, 2, ac);
            SelectObject(hdc, apen as *mut _);
            MoveToEx(hdc, x + 1, y + 1, null_mut());
            LineTo(hdc, x + w - 1, y + 1);
            SelectObject(hdc, open);
            DeleteObject(apen as *mut _);
        }

        SelectObject(hdc, obr);
        SelectObject(hdc, open);
        DeleteObject(br as *mut _);
        DeleteObject(pen as *mut _);
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn draw_button(
        hdc: HDC,
        rc: HitRect,
        label: &str,
        selected_tab: bool,
        hovered: bool,
        pressed: bool,
        accent_clr: u32,
        f_btn: HFONT,
    ) {
        let fill = if pressed {
            CLR_BTN_ACTIVE
        } else if hovered {
            CLR_BTN_HOVER
        } else if selected_tab {
            CLR_SURFACE_HI
        } else {
            CLR_BTN_IDLE
        };

        let border = if selected_tab || hovered || pressed {
            accent_clr
        } else {
            CLR_BORDER
        };

        let top_bar = if selected_tab || pressed {
            Some(accent_clr)
        } else {
            None
        };

        draw_card(hdc, rc.x, rc.y, rc.w, rc.h, fill, border, top_bar);

        let of = SelectObject(hdc, f_btn as *mut _);
        let txt_clr = if selected_tab || hovered {
            CLR_TEXT
        } else {
            CLR_CYAN_SOFT
        };
        draw_clipped(
            hdc,
            rc.x + 6,
            rc.y,
            rc.w - 12,
            rc.h,
            label,
            txt_clr,
            DT_CENTER,
        );
        SelectObject(hdc, of);
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn draw_input_box(
        hdc: HDC,
        rc: HitRect,
        label: &str,
        value: &str,
        placeholder: &str,
        focused: bool,
        hovered: bool,
        f_lbl: HFONT,
        f_val: HFONT,
    ) {
        let of = SelectObject(hdc, f_lbl as *mut _);
        draw_clipped(
            hdc,
            rc.x,
            rc.y - 18,
            rc.w,
            16,
            label,
            if focused { CLR_CYAN_SOFT } else { CLR_MUTED },
            DT_LEFT,
        );

        let fill = if focused {
            CLR_INPUT_FOCUS
        } else if hovered {
            CLR_SURFACE_HI
        } else {
            CLR_INPUT_BG
        };
        let border = if focused {
            CLR_CYAN
        } else if hovered {
            CLR_CYAN_SOFT
        } else {
            CLR_BORDER
        };
        draw_card(
            hdc,
            rc.x,
            rc.y,
            rc.w,
            rc.h,
            fill,
            border,
            if focused { Some(CLR_CYAN) } else { None },
        );

        SelectObject(hdc, f_val as *mut _);
        let display = if value.is_empty() {
            placeholder
        } else if focused {
            &format!("{value}_")
        } else {
            value
        };
        let clr = if value.is_empty() {
            CLR_MUTED
        } else {
            CLR_TEXT
        };
        draw_clipped(hdc, rc.x + 8, rc.y, rc.w - 16, rc.h, display, clr, DT_LEFT);
        SelectObject(hdc, of);
    }

    unsafe fn draw_shield(hdc: HDC, x: i32, y: i32, sz: i32, active: bool) {
        let bg_b = CreateSolidBrush(CLR_BG);
        let rim_p = CreatePen(PS_SOLID, 2, CLR_CYAN);
        let ring_p = CreatePen(PS_SOLID, 1, CLR_CYAN_SOFT);
        let core_b = CreateSolidBrush(if active { CLR_EMERALD } else { CLR_AMBER });

        let ob = SelectObject(hdc, bg_b as *mut _);
        let op = SelectObject(hdc, rim_p as *mut _);

        let cx = x + sz / 2;
        let top = y + 3;
        let bot = y + sz - 3;
        let left = x + 5;
        let right = x + sz - 5;
        let mid = y + (sz * 52) / 100;

        let pts = [
            POINT { x: cx, y: top },
            POINT {
                x: right,
                y: top + sz / 7,
            },
            POINT {
                x: right - 2,
                y: mid + sz / 7,
            },
            POINT { x: cx, y: bot },
            POINT {
                x: left + 2,
                y: mid + sz / 7,
            },
            POINT {
                x: left,
                y: top + sz / 7,
            },
        ];
        Polygon(hdc, pts.as_ptr(), pts.len() as i32);

        let cy = y + (sz * 47) / 100;
        let rr = (sz / 5).max(5);
        SelectObject(hdc, ring_p as *mut _);
        Ellipse(hdc, cx - rr, cy - rr, cx + rr, cy + rr);

        let rc = (sz / 11).max(3);
        SelectObject(hdc, core_b as *mut _);
        Ellipse(hdc, cx - rc, cy - rc, cx + rc, cy + rc);

        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(bg_b as *mut _);
        DeleteObject(rim_p as *mut _);
        DeleteObject(ring_p as *mut _);
        DeleteObject(core_b as *mut _);
    }

    fn input_rects(win_w: i32) -> (HitRect, HitRect, HitRect, HitRect) {
        let margin = 18;
        let inner_w = (win_w - margin * 2).max(740);
        let row_y = 216;
        let ih = 28;
        let gap = 12;
        let col1_w = 175;
        let col2_w = 210;
        let rem_w = (inner_w - col1_w - col2_w - gap * 2).max(260);
        let col3_w = (rem_w / 2).max(120);
        let col4_w = (rem_w - col3_w).max(120);

        let x1 = margin;
        let x2 = x1 + col1_w + gap;
        let x3 = x2 + col2_w + gap;
        let x4 = x3 + col3_w + gap;

        (
            HitRect {
                id: ControlId::FieldBoxName,
                x: x1,
                y: row_y,
                w: col1_w,
                h: ih,
            },
            HitRect {
                id: ControlId::FieldPolicyId,
                x: x2,
                y: row_y,
                w: col2_w,
                h: ih,
            },
            HitRect {
                id: ControlId::FieldStagingToken,
                x: x3,
                y: row_y,
                w: col3_w,
                h: ih,
            },
            HitRect {
                id: ControlId::FieldContentHash,
                x: x4,
                y: row_y,
                w: col4_w,
                h: ih,
            },
        )
    }

    fn build_hit_rects(tab: ActiveTab, win_w: i32, box_count: usize) -> Vec<HitRect> {
        let margin = 18;
        let tab_y = 112;
        let tab_h = 30;
        let mut rects = vec![
            HitRect {
                id: ControlId::TabOverview,
                x: margin,
                y: tab_y,
                w: 108,
                h: tab_h,
            },
            HitRect {
                id: ControlId::TabBoxes,
                x: margin + 116,
                y: tab_y,
                w: 92,
                h: tab_h,
            },
            HitRect {
                id: ControlId::TabPolicy,
                x: margin + 216,
                y: tab_y,
                w: 98,
                h: tab_h,
            },
            HitRect {
                id: ControlId::Refresh,
                x: (win_w - margin - 104).max(330),
                y: tab_y,
                w: 104,
                h: tab_h,
            },
        ];

        let act_y = 148;
        let act_h = 28;
        let actions = [
            (ControlId::CreateBox, 102),
            (ControlId::AutoName, 86),
            (ControlId::BoxDetails, 76),
            (ControlId::PrevBox, 58),
            (ControlId::NextBox, 58),
            (ControlId::ResetBox, 72),
            (ControlId::PurgeBox, 72),
            (ControlId::PasteField, 66),
            (ControlId::ClearField, 66),
            (ControlId::ValidatePolicy, 94),
            (ControlId::StageExecCheck, 116),
        ];
        let mut ax = margin;
        for (id, bw) in actions {
            if ax + bw <= win_w - margin {
                rects.push(HitRect {
                    id,
                    x: ax,
                    y: act_y,
                    w: bw,
                    h: act_h,
                });
                ax += bw + 6;
            }
        }

        let (f1, f2, f3, f4) = input_rects(win_w);
        rects.extend_from_slice(&[f1, f2, f3, f4]);

        if tab == ActiveTab::Boxes {
            let body_top = 258;
            for i in 0..box_count.min(6) {
                let ry = body_top + 44 + (i as i32 * 24);
                rects.push(HitRect {
                    id: ControlId::SelectBoxRow(i),
                    x: margin + 26,
                    y: ry,
                    w: (win_w - margin * 2 - 52).max(200),
                    h: 22,
                });
            }
        }

        rects
    }

    static mut STATE_PTR: *mut Mutex<GuiState> = null_mut();
    static mut ICON_BIG_H: HICON = null_mut();
    static mut ICON_SM_H: HICON = null_mut();

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_CREATE => {
                if !ICON_BIG_H.is_null() {
                    SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, ICON_BIG_H as LPARAM);
                }
                if !ICON_SM_H.is_null() {
                    SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, ICON_SM_H as LPARAM);
                }
                0
            }
            WM_SIZE => {
                InvalidateRect(hwnd, null(), 0);
                0
            }
            WM_ERASEBKGND => 1,
            WM_KEYDOWN => {
                let vk = wparam;
                let ctrl_down = (unsafe {
                    #[link(name = "user32")]
                    extern "system" {
                        fn GetKeyState(nVirtKey: i32) -> i16;
                    }
                    GetKeyState(0x11)
                } as u16
                    & 0x8000)
                    != 0;
                if ctrl_down && (vk == 0x56 || vk == 0x76) {
                    if !STATE_PTR.is_null() {
                        if let Ok(mut st) = (*STATE_PTR).lock() {
                            paste_into_focused(&mut st);
                            InvalidateRect(hwnd, null(), 0);
                        }
                    }
                    return 0;
                }
                if vk == 0x08usize {
                    if !STATE_PTR.is_null() {
                        if let Ok(mut st) = (*STATE_PTR).lock() {
                            backspace_focused(&mut st);
                            InvalidateRect(hwnd, null(), 0);
                        }
                    }
                    return 0;
                }
                if vk == 0x09usize {
                    if !STATE_PTR.is_null() {
                        if let Ok(mut st) = (*STATE_PTR).lock() {
                            cycle_focus(&mut st);
                            InvalidateRect(hwnd, null(), 0);
                        }
                    }
                    return 0;
                }
                0
            }
            WM_CHAR => {
                let ctrl_down = (unsafe {
                    #[link(name = "user32")]
                    extern "system" {
                        fn GetKeyState(nVirtKey: i32) -> i16;
                    }
                    GetKeyState(0x11)
                } as u16
                    & 0x8000)
                    != 0;
                if !ctrl_down {
                    if let Some(ch) = char::from_u32(wparam as u32) {
                        if !STATE_PTR.is_null() {
                            if let Ok(mut st) = (*STATE_PTR).lock() {
                                push_char_to_focused(&mut st, ch);
                                InvalidateRect(hwnd, null(), 0);
                            }
                        }
                    }
                }
                0
            }
            WM_MOUSEMOVE => {
                let px = (lparam & 0xFFFF) as i16 as i32;
                let py = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let mut rc: RECT = std::mem::zeroed();
                GetClientRect(hwnd, &mut rc);
                let win_w = (rc.right - rc.left).max(820);

                if !STATE_PTR.is_null() {
                    if let Ok(mut st) = (*STATE_PTR).lock() {
                        let rects = build_hit_rects(st.tab, win_w, st.boxes.len());
                        let next_hover = rects.iter().find(|r| r.contains(px, py)).map(|r| r.id);
                        if st.hovered != next_hover {
                            st.hovered = next_hover;
                            InvalidateRect(hwnd, null(), 0);
                        }
                    }
                }
                0
            }
            WM_LBUTTONDOWN => {
                let px = (lparam & 0xFFFF) as i16 as i32;
                let py = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let mut rc: RECT = std::mem::zeroed();
                GetClientRect(hwnd, &mut rc);
                let win_w = (rc.right - rc.left).max(820);

                if !STATE_PTR.is_null() {
                    if let Ok(mut st) = (*STATE_PTR).lock() {
                        let rects = build_hit_rects(st.tab, win_w, st.boxes.len());
                        st.pressed = rects.iter().find(|r| r.contains(px, py)).map(|r| r.id);
                        InvalidateRect(hwnd, null(), 0);
                    }
                }
                0
            }
            WM_LBUTTONUP => {
                let px = (lparam & 0xFFFF) as i16 as i32;
                let py = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let mut rc: RECT = std::mem::zeroed();
                GetClientRect(hwnd, &mut rc);
                let win_w = (rc.right - rc.left).max(820);

                if !STATE_PTR.is_null() {
                    if let Ok(mut st) = (*STATE_PTR).lock() {
                        let rects = build_hit_rects(st.tab, win_w, st.boxes.len());
                        let released_on = rects.iter().find(|r| r.contains(px, py)).map(|r| r.id);
                        let was_pressed = st.pressed.take();
                        if let (Some(p), Some(rel)) = (was_pressed, released_on) {
                            if p == rel {
                                execute_control(&mut st, rel);
                            }
                        }
                        InvalidateRect(hwnd, null(), 0);
                    }
                }
                0
            }
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);

                let mut client_rc: RECT = std::mem::zeroed();
                GetClientRect(hwnd, &mut client_rc);
                let win_w = (client_rc.right - client_rc.left).max(860);
                let win_h = (client_rc.bottom - client_rc.top).max(610);

                let mem_dc = CreateCompatibleDC(hdc);
                let mem_bmp = CreateCompatibleBitmap(hdc, win_w, win_h);
                let old_bmp = SelectObject(mem_dc, mem_bmp as *mut _);

                let bg_br = CreateSolidBrush(CLR_BG);
                let full_rc = RECT {
                    left: 0,
                    top: 0,
                    right: win_w,
                    bottom: win_h,
                };
                FillRect(mem_dc, &full_rc, bg_br);
                DeleteObject(bg_br as *mut _);
                SetBkMode(mem_dc, TRANSPARENT as i32);

                let snap = if !STATE_PTR.is_null() {
                    (*STATE_PTR).lock().map(|g| g.clone()).unwrap_or_default()
                } else {
                    GuiState::default()
                };

                let f_title = make_font(-22, FW_BOLD as i32, "Segoe UI");
                let f_credit = make_font(-12, FW_NORMAL as i32, "Segoe UI");
                let f_sub = make_font(-14, FW_NORMAL as i32, "Segoe UI");
                let f_body = make_font(-14, FW_NORMAL as i32, "Segoe UI");
                let f_mono = make_font(-12, FW_SEMIBOLD as i32, "Consolas");
                let f_kpi = make_font(-17, FW_BOLD as i32, "Segoe UI");
                let f_btn = make_font(-12, FW_SEMIBOLD as i32, "Segoe UI");

                let old_f = SelectObject(mem_dc, f_title as *mut _);
                let margin = 18;
                let inner_w = win_w - (margin * 2);
                let status_clr = if snap.broker_online {
                    CLR_EMERALD
                } else {
                    CLR_AMBER
                };

                draw_card(
                    mem_dc,
                    margin,
                    12,
                    inner_w,
                    86,
                    CLR_SURFACE,
                    CLR_BORDER,
                    Some(CLR_CYAN),
                );
                draw_shield(mem_dc, margin + 12, 21, 66, snap.broker_online);

                SelectObject(mem_dc, f_title as *mut _);
                draw_clipped(
                    mem_dc,
                    margin + 90,
                    17,
                    165,
                    28,
                    "CFSS Glasswall",
                    CLR_TEXT,
                    DT_LEFT,
                );

                SelectObject(mem_dc, f_credit as *mut _);
                draw_clipped(
                    mem_dc,
                    margin + 258,
                    22,
                    160,
                    22,
                    "by @salmanchrayti",
                    CLR_MUTED,
                    DT_LEFT,
                );

                SelectObject(mem_dc, f_sub as *mut _);
                draw_clipped(
                    mem_dc,
                    margin + 90,
                    46,
                    inner_w - 275,
                    20,
                    "File-Centric Strict Sandbox  •  Windows 10/11 (x64)",
                    CLR_CYAN_SOFT,
                    DT_LEFT,
                );

                SelectObject(mem_dc, f_mono as *mut _);
                draw_clipped(
                    mem_dc,
                    margin + 90,
                    69,
                    inner_w - 110,
                    20,
                    "Default-Deny  |  Named Pipe IPC  |  BoxId: n/f + 16 hex",
                    CLR_MUTED,
                    DT_LEFT,
                );

                draw_clipped(
                    mem_dc,
                    win_w - margin - 165,
                    19,
                    150,
                    24,
                    if snap.broker_online {
                        "BROKER: ONLINE"
                    } else {
                        "BROKER: GUARDED"
                    },
                    status_clr,
                    DT_RIGHT,
                );

                let rects = build_hit_rects(snap.tab, win_w, snap.boxes.len());
                for r in &rects {
                    match r.id {
                        ControlId::FieldBoxName
                        | ControlId::FieldPolicyId
                        | ControlId::FieldStagingToken
                        | ControlId::FieldContentHash
                        | ControlId::SelectBoxRow(_) => {}
                        _ => {
                            let is_hov = snap.hovered == Some(r.id);
                            let is_prs = snap.pressed == Some(r.id);
                            let (lbl, is_sel, acc) = match r.id {
                                ControlId::TabOverview => {
                                    ("Overview", snap.tab == ActiveTab::Overview, CLR_CYAN)
                                }
                                ControlId::TabBoxes => {
                                    ("Boxes", snap.tab == ActiveTab::Boxes, CLR_CYAN)
                                }
                                ControlId::TabPolicy => {
                                    ("Policy", snap.tab == ActiveTab::Policy, CLR_CYAN)
                                }
                                ControlId::CreateBox => ("+ Create Box", false, CLR_EMERALD),
                                ControlId::AutoName => ("Auto Name", false, CLR_CYAN_SOFT),
                                ControlId::BoxDetails => ("Details", false, CLR_CYAN),
                                ControlId::PrevBox => ("Prev", false, CLR_CYAN_SOFT),
                                ControlId::NextBox => ("Next", false, CLR_CYAN_SOFT),
                                ControlId::ResetBox => ("Reset", false, CLR_AMBER),
                                ControlId::PurgeBox => ("Purge", false, CLR_CORAL),
                                ControlId::PasteField => ("Paste", false, CLR_CYAN),
                                ControlId::ClearField => ("Clear", false, CLR_CORAL),
                                ControlId::ValidatePolicy => ("Validate*", false, CLR_MUTED),
                                ControlId::StageExecCheck => ("Stage/Exec*", false, CLR_AMBER),
                                ControlId::Refresh => ("Refresh", false, CLR_CYAN),
                                _ => ("", false, CLR_BORDER),
                            };
                            draw_button(mem_dc, *r, lbl, is_sel, is_hov, is_prs, acc, f_btn);
                        }
                    }
                }

                let (r_box, r_pol, r_tok, r_hsh) = input_rects(win_w);
                draw_input_box(
                    mem_dc,
                    r_box,
                    "Box Name / ID",
                    &snap.box_input,
                    "cfss-box-1",
                    snap.focused_field == Some(FieldId::BoxName),
                    snap.hovered == Some(ControlId::FieldBoxName),
                    f_mono,
                    f_mono,
                );
                draw_input_box(
                    mem_dc,
                    r_pol,
                    "Policy ID",
                    &snap.policy_id,
                    "strict-exe-untrusted-v1",
                    snap.focused_field == Some(FieldId::PolicyId),
                    snap.hovered == Some(ControlId::FieldPolicyId),
                    f_mono,
                    f_mono,
                );
                draw_input_box(
                    mem_dc,
                    r_tok,
                    "Staging Token",
                    &snap.staging_token_input,
                    "issued token",
                    snap.focused_field == Some(FieldId::StagingToken),
                    snap.hovered == Some(ControlId::FieldStagingToken),
                    f_mono,
                    f_mono,
                );
                draw_input_box(
                    mem_dc,
                    r_hsh,
                    "Content Hash (SHA-256)",
                    &snap.content_hash_input,
                    "64-hex sha256",
                    snap.focused_field == Some(FieldId::ContentHash),
                    snap.hovered == Some(ControlId::FieldContentHash),
                    f_mono,
                    f_mono,
                );

                let body_top = 256;
                let body_h = (win_h - body_top - 60).max(200);
                draw_card(
                    mem_dc,
                    margin,
                    body_top,
                    inner_w,
                    body_h,
                    CLR_SURFACE,
                    CLR_BORDER,
                    None,
                );

                match snap.tab {
                    ActiveTab::Overview => {
                        let gap = 12;
                        let kw = ((inner_w - 28 - (gap * 2)) / 3).max(180);
                        let ky = body_top + 12;
                        let kh = 88;

                        let k1_x = margin + 14;
                        let k2_x = k1_x + kw + gap;
                        let k3_x = k2_x + kw + gap;

                        draw_card(
                            mem_dc,
                            k1_x,
                            ky,
                            kw,
                            kh,
                            CLR_SURFACE_HI,
                            CLR_BORDER,
                            Some(status_clr),
                        );
                        draw_card(
                            mem_dc,
                            k2_x,
                            ky,
                            kw,
                            kh,
                            CLR_SURFACE_HI,
                            CLR_BORDER,
                            Some(CLR_CYAN),
                        );
                        draw_card(
                            mem_dc,
                            k3_x,
                            ky,
                            kw,
                            kh,
                            CLR_SURFACE_HI,
                            CLR_BORDER,
                            Some(CLR_EMERALD),
                        );

                        SelectObject(mem_dc, f_mono as *mut _);
                        draw_clipped(
                            mem_dc,
                            k1_x + 12,
                            ky + 8,
                            kw - 24,
                            16,
                            "BROKER SESSION",
                            CLR_MUTED,
                            DT_LEFT,
                        );
                        draw_clipped(
                            mem_dc,
                            k2_x + 12,
                            ky + 8,
                            kw - 24,
                            16,
                            "ACTIVE BOXES",
                            CLR_MUTED,
                            DT_LEFT,
                        );
                        draw_clipped(
                            mem_dc,
                            k3_x + 12,
                            ky + 8,
                            kw - 24,
                            16,
                            "ACTIVE POLICY",
                            CLR_MUTED,
                            DT_LEFT,
                        );

                        SelectObject(mem_dc, f_kpi as *mut _);
                        draw_clipped(
                            mem_dc,
                            k1_x + 12,
                            ky + 28,
                            kw - 24,
                            26,
                            if snap.broker_online {
                                "ONLINE"
                            } else {
                                "OFFLINE"
                            },
                            status_clr,
                            DT_LEFT,
                        );
                        draw_clipped(
                            mem_dc,
                            k2_x + 12,
                            ky + 28,
                            kw - 24,
                            26,
                            &format!("{} Box(es)", snap.boxes.len()),
                            CLR_TEXT,
                            DT_LEFT,
                        );
                        draw_clipped(
                            mem_dc,
                            k3_x + 12,
                            ky + 28,
                            kw - 24,
                            26,
                            &snap.policy_id,
                            CLR_CYAN_SOFT,
                            DT_LEFT,
                        );

                        SelectObject(mem_dc, f_mono as *mut _);
                        draw_clipped(
                            mem_dc,
                            k1_x + 12,
                            ky + 58,
                            kw - 24,
                            20,
                            &snap.broker_short,
                            CLR_MUTED,
                            DT_LEFT,
                        );
                        draw_clipped(
                            mem_dc,
                            k2_x + 12,
                            ky + 58,
                            kw - 24,
                            20,
                            "AppContainer + Job + WFP",
                            CLR_MUTED,
                            DT_LEFT,
                        );
                        draw_clipped(
                            mem_dc,
                            k3_x + 12,
                            ky + 58,
                            kw - 24,
                            20,
                            &snap.policy_note,
                            CLR_MUTED,
                            DT_LEFT,
                        );

                        let py = ky + kh + 12;
                        let ph = (body_h - (py - body_top) - 12).max(104);
                        draw_card(
                            mem_dc,
                            margin + 14,
                            py,
                            inner_w - 28,
                            ph,
                            CLR_SURFACE_HI,
                            CLR_BORDER,
                            Some(CLR_CYAN),
                        );

                        SelectObject(mem_dc, f_mono as *mut _);
                        draw_clipped(
                            mem_dc,
                            margin + 28,
                            py + 8,
                            inner_w - 56,
                            20,
                            "BROKER OPERATIONS & QUICK GUIDE",
                            CLR_CYAN_SOFT,
                            DT_LEFT,
                        );

                        let ops_line = if snap.ops_summary.is_empty() {
                            "Enabled: Status, ListBoxes, CreateBox, Details, ResetBox, PurgeBox | Disabled: ValidatePolicy".to_string()
                        } else {
                            snap.ops_summary.join("  |  ")
                        };
                        draw_clipped(
                            mem_dc,
                            margin + 28,
                            py + 30,
                            inner_w - 56,
                            20,
                            &ops_line,
                            CLR_TEXT,
                            DT_LEFT,
                        );
                        draw_clipped(
                            mem_dc,
                            margin + 28,
                            py + 52,
                            inner_w - 56,
                            20,
                            "StageInput & ExecuteApprovedRequest are NotImplemented in broker; use Paste/Clear/Auto Name above to test inputs.",
                            CLR_AMBER,
                            DT_LEFT,
                        );
                        draw_clipped(
                            mem_dc,
                            margin + 28,
                            py + 74,
                            inner_w - 56,
                            20,
                            "Quick start: Click 'Auto Name' -> '+ Create Box' -> open 'Boxes' tab to inspect, Reset, or Purge.",
                            CLR_MUTED,
                            DT_LEFT,
                        );
                    }
                    ActiveTab::Boxes => {
                        draw_card(
                            mem_dc,
                            margin + 14,
                            body_top + 12,
                            inner_w - 28,
                            body_h - 24,
                            CLR_SURFACE_HI,
                            CLR_BORDER,
                            Some(CLR_CYAN),
                        );
                        SelectObject(mem_dc, f_mono as *mut _);
                        draw_clipped(mem_dc, margin + 28, body_top + 20, inner_w - 56, 20, "ISOLATED BOXES (CLICK ANY ROW TO SELECT, THEN USE DETAILS / RESET / PURGE)", CLR_CYAN_SOFT, DT_LEFT);

                        if snap.boxes.is_empty() {
                            SelectObject(mem_dc, f_body as *mut _);
                            draw_clipped(
                                mem_dc,
                                margin + 28,
                                body_top + 48,
                                inner_w - 56,
                                24,
                                "No boxes found. Click 'Auto Name' then '+ Create Box' above.",
                                CLR_MUTED,
                                DT_LEFT,
                            );
                        } else {
                            for (i, box_id) in snap.boxes.iter().take(6).enumerate() {
                                let sel = i == snap.selected_idx;
                                let ry = body_top + 44 + (i as i32 * 24);
                                if sel {
                                    draw_card(
                                        mem_dc,
                                        margin + 26,
                                        ry,
                                        inner_w - 52,
                                        22,
                                        CLR_BTN_IDLE,
                                        CLR_EMERALD,
                                        None,
                                    );
                                }
                                SelectObject(mem_dc, f_mono as *mut _);
                                draw_clipped(
                                    mem_dc,
                                    margin + 34,
                                    ry,
                                    inner_w - 68,
                                    22,
                                    &format!(
                                        "{}  {box_id}",
                                        if sel { "[SELECTED]" } else { "          " }
                                    ),
                                    if sel { CLR_EMERALD } else { CLR_TEXT },
                                    DT_LEFT,
                                );
                            }
                        }

                        SelectObject(mem_dc, f_mono as *mut _);
                        draw_clipped(
                            mem_dc,
                            margin + 28,
                            body_top + body_h - 46,
                            inner_w - 56,
                            22,
                            &snap.box_details_line,
                            CLR_CYAN_SOFT,
                            DT_LEFT,
                        );
                    }
                    ActiveTab::Policy => {
                        draw_card(
                            mem_dc,
                            margin + 14,
                            body_top + 12,
                            inner_w - 28,
                            body_h - 24,
                            CLR_SURFACE_HI,
                            CLR_BORDER,
                            Some(CLR_EMERALD),
                        );
                        SelectObject(mem_dc, f_mono as *mut _);
                        draw_clipped(
                            mem_dc,
                            margin + 28,
                            body_top + 20,
                            inner_w - 56,
                            20,
                            "POLICY ENGINE & BROKER CONTRACT",
                            CLR_CYAN_SOFT,
                            DT_LEFT,
                        );
                        SelectObject(mem_dc, f_body as *mut _);
                        draw_clipped(
                            mem_dc,
                            margin + 28,
                            body_top + 48,
                            inner_w - 56,
                            22,
                            &format!("Policy ID: {}", snap.policy_id),
                            CLR_TEXT,
                            DT_LEFT,
                        );
                        draw_clipped(
                            mem_dc,
                            margin + 28,
                            body_top + 74,
                            inner_w - 56,
                            22,
                            &snap.policy_note,
                            if snap.unsupported_count == 0 {
                                CLR_EMERALD
                            } else {
                                CLR_AMBER
                            },
                            DT_LEFT,
                        );
                        SelectObject(mem_dc, f_mono as *mut _);
                        draw_clipped(
                            mem_dc,
                            margin + 28,
                            body_top + 102,
                            inner_w - 56,
                            20,
                            &format!("SHA-256: {}", snap.policy_hash),
                            CLR_EMERALD,
                            DT_LEFT,
                        );
                        draw_clipped(mem_dc, margin + 28, body_top + 128, inner_w - 56, 20, "* ValidatePolicy is Disabled in broker; StageInput & ExecuteApprovedRequest are NotImplemented.", CLR_AMBER, DT_LEFT);
                    }
                }

                let st_y = win_h - 50;
                SelectObject(mem_dc, f_mono as *mut _);
                draw_clipped(
                    mem_dc,
                    margin,
                    st_y,
                    inner_w,
                    20,
                    &format!("Status: {}", snap.action_banner),
                    if snap.action_ok {
                        CLR_EMERALD
                    } else {
                        CLR_CORAL
                    },
                    DT_LEFT,
                );

                let foot_y = win_h - 26;
                draw_clipped(
                    mem_dc,
                    margin,
                    foot_y,
                    (inner_w / 2).max(160),
                    20,
                    &snap.synced_utc,
                    CLR_MUTED,
                    DT_LEFT,
                );
                draw_clipped(
                    mem_dc,
                    margin + (inner_w / 2),
                    foot_y,
                    (inner_w / 2).max(160),
                    20,
                    "CFSS Glasswall  •  @salmanchrayti",
                    CLR_MUTED,
                    DT_RIGHT,
                );

                BitBlt(hdc, 0, 0, win_w, win_h, mem_dc, 0, 0, SRCCOPY);

                SelectObject(mem_dc, old_f);
                SelectObject(mem_dc, old_bmp);
                DeleteObject(mem_bmp as *mut _);
                DeleteDC(mem_dc);

                DeleteObject(f_title as *mut _);
                DeleteObject(f_credit as *mut _);
                DeleteObject(f_sub as *mut _);
                DeleteObject(f_body as *mut _);
                DeleteObject(f_mono as *mut _);
                DeleteObject(f_kpi as *mut _);
                DeleteObject(f_btn as *mut _);

                EndPaint(hwnd, &ps);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe fn load_icons() -> (HICON, HICON) {
        let paths = ["crates\\cfss-gui\\assets\\cfss.ico", "assets\\cfss.ico"];
        for p in paths {
            if std::path::Path::new(p).exists() {
                let wp = wide(p);
                let big = LoadImageW(null_mut(), wp.as_ptr(), IMAGE_ICON, 48, 48, LR_LOADFROMFILE);
                let sm = LoadImageW(null_mut(), wp.as_ptr(), IMAGE_ICON, 16, 16, LR_LOADFROMFILE);
                if !big.is_null() {
                    return (
                        big as HICON,
                        if sm.is_null() {
                            big as HICON
                        } else {
                            sm as HICON
                        },
                    );
                }
            }
        }
        (null_mut(), null_mut())
    }

    pub fn main() {
        let mut state = GuiState::default();
        refresh_all(&mut state);
        let shared = Arc::new(Mutex::new(state));

        unsafe {
            STATE_PTR = Arc::as_ptr(&shared) as *mut Mutex<GuiState>;
            let (big_icon, sm_icon) = load_icons();
            ICON_BIG_H = big_icon;
            ICON_SM_H = sm_icon;

            let hinst = GetModuleHandleW(null());
            let cls = wide("CfssGlasswallDarkUi");
            let title = wide("CFSS Glasswall");

            let wc = WNDCLASSW {
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: ICON_BIG_H,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: CreateSolidBrush(CLR_BG),
                lpszMenuName: null(),
                lpszClassName: cls.as_ptr(),
            };

            RegisterClassW(&wc);

            CreateWindowExW(
                0,
                cls.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                60,
                40,
                1060,
                620,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

#[cfg(windows)]
pub fn main() {
    win_impl::main()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("cfss-gui is only supported on Windows");
}
