#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
pub fn main() {
    eprintln!("cfss-gui is a native Windows (Win32/GDI) executable.");
}

#[cfg(windows)]
mod win_impl {
    use cfss_client::BrokerClient;
    use cfss_core::Policy;
    use std::ffi::OsStr;
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    // GitHub Primer Dark colors (COLORREF is 0x00BBGGRR)
    const CLR_CANVAS: u32 = 0x0017110D; // #0D1117
    const CLR_CARD: u32 = 0x00221B16; // #161B22
    const CLR_CARD_ALT: u32 = 0x001D1612; // #12161D
    const CLR_BORDER: u32 = 0x003D3630; // #30363D
    const CLR_BLUE: u32 = 0x00FFA658; // #58A6FF
    const CLR_BLUE_SOFT: u32 = 0x00FF8B38; // #388BFF
    const CLR_TEXT: u32 = 0x00F3EDE6; // #E6EDF3
    const CLR_MUTED: u32 = 0x009E948B; // #8B949E
    const CLR_GREEN: u32 = 0x0050B93F; // #3FB950
    const CLR_AMBER: u32 = 0x002299D2; // #D29922

    const ID_TAB_DASH: isize = 3001;
    const ID_TAB_BROKER: isize = 3002;
    const ID_TAB_POLICY: isize = 3003;
    const ID_BTN_SYNC: isize = 3010;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TabView {
        Dashboard,
        Broker,
        Policy,
    }

    #[derive(Clone)]
    struct AppModel {
        tab: TabView,
        connected: bool,
        broker_status: String,
        boxes_summary: String,
        policy_summary: String,
        policy_digest: String,
        synced_at: String,
    }

    impl Default for AppModel {
        fn default() -> Self {
            Self {
                tab: TabView::Dashboard,
                connected: false,
                broker_status: "Pipe: \\\\.\\pipe\\CFSSBroker — pending probe".into(),
                boxes_summary: "Boxes: awaiting broker response".into(),
                policy_summary: "Policy: strict-exe-untrusted-v1".into(),
                policy_digest: "SHA-256: not computed yet".into(),
                synced_at: "Synced: --:--:--".into(),
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(once(0)).collect()
    }

    fn current_time() -> String {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let day_secs = secs % 86400;
        let h = day_secs / 3600;
        let m = (day_secs % 3600) / 60;
        let s = day_secs % 60;
        format!("Synced UTC: {:02}:{:02}:{:02}", h, m, s)
    }

    fn refresh_model(m: &mut AppModel) {
        match BrokerClient::connect() {
            Ok(mut client) => {
                m.connected = true;
                m.broker_status =
                    "Broker ONLINE  •  Authenticated Pipe \\\\.\\pipe\\CFSSBroker".into();
                m.boxes_summary = match client.list_boxes() {
                    Ok(items) if items.is_empty() => {
                        "Boxes (0): No isolated boxes registered".into()
                    }
                    Ok(items) => format!("Boxes ({}): {}", items.len(), items.join(", ")),
                    Err(e) => format!("Boxes Query Error: {e}"),
                };
            }
            Err(e) => {
                m.connected = false;
                m.broker_status = format!("Broker OFFLINE / Guarded ({e})");
                m.boxes_summary = "Boxes: Fail-closed until CFSSBroker service is reachable".into();
            }
        }

        match std::fs::read_to_string("policies\\strict-exe.yaml") {
            Ok(content) => match Policy::from_yaml(&content) {
                Ok(pol) => {
                    let unsup = pol.unsupported_by_current_runner().len();
                    m.policy_summary = format!(
                        "Policy: {}  •  Runner: FAIL-CLOSED ({} unsupported items)",
                        pol.policy_id, unsup
                    );
                    m.policy_digest = format!("SHA-256: {}", pol.hash());
                }
                Err(e) => {
                    m.policy_summary = format!("Policy Invalid: {e}");
                    m.policy_digest = "SHA-256: n/a".into();
                }
            },
            Err(e) => {
                m.policy_summary = format!("Policy Unreadable: {e}");
                m.policy_digest = "SHA-256: n/a".into();
            }
        }

        m.synced_at = current_time();
    }

    unsafe fn create_ui_font(height: i32, weight: i32, face: &str) -> HFONT {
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

    unsafe fn draw_str(hdc: HDC, x: i32, y: i32, text: &str, color: u32) {
        SetTextColor(hdc, color);
        let w = wide(text);
        TextOutW(hdc, x, y, w.as_ptr(), (w.len() - 1) as i32);
    }

    unsafe fn draw_brand_mark(hdc: HDC, x: i32, y: i32, sz: i32) {
        let badge_b = CreateSolidBrush(CLR_CARD_ALT);
        let ring_p = CreatePen(PS_SOLID, 2, CLR_BLUE);
        let core_b = CreateSolidBrush(CLR_CANVAS);
        let pulse_b = CreateSolidBrush(CLR_GREEN);

        let ob = SelectObject(hdc, badge_b as *mut _);
        let op = SelectObject(hdc, ring_p as *mut _);

        let pts = [
            POINT {
                x: x + sz / 2,
                y: y + 4,
            },
            POINT {
                x: x + sz - 5,
                y: y + sz / 4,
            },
            POINT {
                x: x + sz - 11,
                y: y + (sz * 3) / 4,
            },
            POINT {
                x: x + sz / 2,
                y: y + sz - 4,
            },
            POINT {
                x: x + 11,
                y: y + (sz * 3) / 4,
            },
            POINT {
                x: x + 5,
                y: y + sz / 4,
            },
        ];
        Polygon(hdc, pts.as_ptr(), pts.len() as i32);

        let cx = x + sz / 2;
        let cy = y + sz / 2 + 2;
        SelectObject(hdc, core_b as *mut _);
        Ellipse(hdc, cx - 14, cy - 14, cx + 14, cy + 14);

        SelectObject(hdc, pulse_b as *mut _);
        Ellipse(hdc, cx - 5, cy - 5, cx + 5, cy + 5);

        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(badge_b as *mut _);
        DeleteObject(ring_p as *mut _);
        DeleteObject(core_b as *mut _);
        DeleteObject(pulse_b as *mut _);
    }

    unsafe fn draw_pipeline_diagram(
        hdc: HDC,
        x: i32,
        y: i32,
        w: i32,
        mono_font: HFONT,
        ui_font: HFONT,
    ) {
        let panel_b = CreateSolidBrush(CLR_CARD_ALT);
        let node_b = CreateSolidBrush(CLR_CARD);
        let border_p = CreatePen(PS_SOLID, 1, CLR_BLUE_SOFT);
        let wire_p = CreatePen(PS_SOLID, 2, CLR_BLUE);

        let ob = SelectObject(hdc, panel_b as *mut _);
        let op = SelectObject(hdc, border_p as *mut _);

        Rectangle(hdc, x, y, x + w, y + 132);
        SelectObject(hdc, mono_font as *mut _);
        draw_str(
            hdc,
            x + 16,
            y + 12,
            "EXECUTION PIPELINE  //  NAMED PIPE & FAIL-CLOSED GUARD",
            CLR_BLUE,
        );

        let stage_w = (w - 96) / 3;
        let sy = y + 40;
        let sh = 74;
        let s1 = x + 16;
        let s2 = s1 + stage_w + 32;
        let s3 = s2 + stage_w + 32;

        SelectObject(hdc, node_b as *mut _);
        Rectangle(hdc, s1, sy, s1 + stage_w, sy + sh);
        Rectangle(hdc, s2, sy, s2 + stage_w, sy + sh);
        Rectangle(hdc, s3, sy, s3 + stage_w, sy + sh);

        SelectObject(hdc, wire_p as *mut _);
        let mid = sy + sh / 2;
        MoveToEx(hdc, s1 + stage_w, mid, null_mut());
        LineTo(hdc, s2, mid);
        MoveToEx(hdc, s2 + stage_w, mid, null_mut());
        LineTo(hdc, s3, mid);

        SelectObject(hdc, ui_font as *mut _);
        draw_str(hdc, s1 + 14, sy + 12, "1. cfss-gui / cfss", CLR_TEXT);
        draw_str(hdc, s2 + 14, sy + 12, "2. CFSSBroker", CLR_GREEN);
        draw_str(hdc, s3 + 14, sy + 12, "3. cfss-runner", CLR_AMBER);

        SelectObject(hdc, mono_font as *mut _);
        draw_str(hdc, s1 + 14, sy + 38, "\\\\.\\pipe\\CFSSBroker", CLR_MUTED);
        draw_str(hdc, s2 + 14, sy + 38, "Auth + BoxId + ACLs", CLR_MUTED);
        draw_str(hdc, s3 + 14, sy + 38, "Fail-Closed Refusal", CLR_MUTED);

        SelectObject(hdc, ob);
        SelectObject(hdc, op);
        DeleteObject(panel_b as *mut _);
        DeleteObject(node_b as *mut _);
        DeleteObject(border_p as *mut _);
        DeleteObject(wire_p as *mut _);
    }

    static mut MODEL_PTR: *mut Mutex<AppModel> = null_mut();

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_COMMAND => {
                let cmd = (wparam & 0xFFFF) as isize;
                if !MODEL_PTR.is_null() {
                    if let Ok(mut guard) = (*MODEL_PTR).lock() {
                        match cmd {
                            ID_TAB_DASH => guard.tab = TabView::Dashboard,
                            ID_TAB_BROKER => guard.tab = TabView::Broker,
                            ID_TAB_POLICY => guard.tab = TabView::Policy,
                            ID_BTN_SYNC => refresh_model(&mut guard),
                            _ => {}
                        }
                    }
                    InvalidateRect(hwnd, null(), 1);
                }
                0
            }
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);

                let bg_b = CreateSolidBrush(CLR_CANVAS);
                let card_b = CreateSolidBrush(CLR_CARD);
                let border_p = CreatePen(PS_SOLID, 1, CLR_BORDER);

                let title_f = create_ui_font(-24, FW_BOLD as i32, "Segoe UI");
                let body_f = create_ui_font(-17, FW_NORMAL as i32, "Segoe UI");
                let mono_f = create_ui_font(-15, FW_SEMIBOLD as i32, "Consolas");

                FillRect(hdc, &ps.rcPaint, bg_b);
                SetBkMode(hdc, TRANSPARENT as i32);

                let ob = SelectObject(hdc, card_b as *mut _);
                let op = SelectObject(hdc, border_p as *mut _);
                let of = SelectObject(hdc, title_f as *mut _);

                // Header Banner
                Rectangle(hdc, 20, 16, 880, 112);
                draw_brand_mark(hdc, 32, 26, 76);

                draw_str(
                    hdc,
                    122,
                    26,
                    "CFSS v0.1  •  GitHub Dark Sandbox Console",
                    CLR_TEXT,
                );

                SelectObject(hdc, body_f as *mut _);
                draw_str(
                hdc,
                122,
                56,
                "Enterprise Native Rust Executable (cfss-gui.exe)  |  Named Pipe IPC  |  Fail-Closed ACLs",
                CLR_BLUE,
            );

                SelectObject(hdc, mono_f as *mut _);
                draw_str(
                hdc,
                122,
                82,
                "Target: Windows x64   BoxId Format: n/f + 16 hex   Policy: strict-exe-untrusted-v1",
                CLR_MUTED,
            );

                let snap = if !MODEL_PTR.is_null() {
                    (*MODEL_PTR).lock().map(|g| g.clone()).unwrap_or_default()
                } else {
                    AppModel::default()
                };

                let status_clr = if snap.connected { CLR_GREEN } else { CLR_AMBER };

                // Main Workspace Surface
                SelectObject(hdc, card_b as *mut _);
                Rectangle(hdc, 20, 166, 880, 444);

                match snap.tab {
                    TabView::Dashboard => {
                        SelectObject(hdc, mono_f as *mut _);
                        draw_str(
                            hdc,
                            38,
                            182,
                            "OVERVIEW  //  LIVE BROKER & POLICY TELEMETRY",
                            CLR_BLUE,
                        );

                        SelectObject(hdc, body_f as *mut _);
                        draw_str(hdc, 38, 210, &snap.broker_status, status_clr);
                        draw_str(hdc, 38, 236, &snap.boxes_summary, CLR_TEXT);
                        draw_str(hdc, 38, 262, &snap.policy_summary, CLR_BLUE);

                        draw_pipeline_diagram(hdc, 38, 292, 824, mono_f, body_f);
                    }
                    TabView::Broker => {
                        SelectObject(hdc, mono_f as *mut _);
                        draw_str(
                            hdc,
                            38,
                            182,
                            "BROKER IPC  //  NAMED PIPE & BOX MANAGEMENT",
                            CLR_BLUE,
                        );

                        SelectObject(hdc, body_f as *mut _);
                        draw_str(hdc, 38, 214, &snap.broker_status, status_clr);
                        draw_str(hdc, 38, 244, &snap.boxes_summary, CLR_TEXT);

                        SelectObject(hdc, mono_f as *mut _);
                        draw_str(
                            hdc,
                            38,
                            282,
                            "CLI Commands: cfss box list | create | details | reset | purge",
                            CLR_MUTED,
                        );
                        draw_str(
                        hdc,
                        38,
                        310,
                        "Security Rule: Caller token verified by CFSSBroker over \\\\.\\pipe\\CFSSBroker",
                        CLR_MUTED,
                    );
                    }
                    TabView::Policy => {
                        SelectObject(hdc, mono_f as *mut _);
                        draw_str(
                            hdc,
                            38,
                            182,
                            "POLICY ENGINE  //  SHA-256 & FAIL-CLOSED GUARD",
                            CLR_BLUE,
                        );

                        SelectObject(hdc, body_f as *mut _);
                        draw_str(hdc, 38, 214, &snap.policy_summary, CLR_TEXT);

                        SelectObject(hdc, mono_f as *mut _);
                        draw_str(hdc, 38, 244, &snap.policy_digest, CLR_GREEN);

                        SelectObject(hdc, body_f as *mut _);
                        draw_str(
                            hdc,
                            38,
                            282,
                            "cfss-runner refuses unbrokered or unsupported operations by default.",
                            CLR_AMBER,
                        );
                    }
                }

                SelectObject(hdc, mono_f as *mut _);
                draw_str(hdc, 38, 456, &snap.synced_at, CLR_MUTED);

                SelectObject(hdc, of);
                SelectObject(hdc, ob);
                SelectObject(hdc, op);

                DeleteObject(title_f as *mut _);
                DeleteObject(body_f as *mut _);
                DeleteObject(mono_f as *mut _);
                DeleteObject(bg_b as *mut _);
                DeleteObject(card_b as *mut _);
                DeleteObject(border_p as *mut _);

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

    pub fn main() {
        let mut model = AppModel::default();
        refresh_model(&mut model);
        let shared = Arc::new(Mutex::new(model));

        unsafe {
            MODEL_PTR = Arc::as_ptr(&shared) as *mut Mutex<AppModel>;
            let hinst = GetModuleHandleW(null());
            let cls = wide("CfssGitHubDarkEnterpriseUi");
            let win_title = wide("CFSS Sandbox Console — GitHub Dark");

            let wc = WNDCLASSW {
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: null_mut(),
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: CreateSolidBrush(CLR_CANVAS),
                lpszMenuName: null(),
                lpszClassName: cls.as_ptr(),
            };

            RegisterClassW(&wc);

            let hwnd = CreateWindowExW(
                0,
                cls.as_ptr(),
                win_title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                80,
                60,
                916,
                525,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );

            let controls = [
                ("Dashboard & Flow", 20, ID_TAB_DASH),
                ("Broker & Boxes", 180, ID_TAB_BROKER),
                ("Policy & Guard", 340, ID_TAB_POLICY),
                ("Sync State", 720, ID_BTN_SYNC),
            ];

            for (label, x, id) in controls {
                let wlbl = wide(label);
                let wcls = wide("BUTTON");
                CreateWindowExW(
                    0,
                    wcls.as_ptr(),
                    wlbl.as_ptr(),
                    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON as u32,
                    x,
                    122,
                    150,
                    32,
                    hwnd,
                    id as HMENU,
                    hinst,
                    null(),
                );
            }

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
