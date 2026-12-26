//! The user's side of a notice before a restart (`docs/spec/patching.md`, `WU-84`, `WU-86`, `WU-132`; `P3.2c`): the window,
//! in the user's session and as that user.
//!
//! It holds nothing but the write end of one pipe, over which it says that it is shown and which button was pressed. It reads
//! no file, and without that pipe it shows nothing.

#![expect(
    unsafe_code,
    reason = "Win32 windows and the inherited thread description live under crates/ownrmm-agent/src/os/"
)]

use std::cell::Cell;
use std::ffi::c_void;
use std::mem::{self, size_of};
use std::ptr;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::notice::{
    Answer, Countdown, NoticeContent, NoticeId, NoticeKind, Said, handle_from_description, plain_message,
};
use windows_sys::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    COLOR_3DSHADOW, COLOR_BTNFACE, COLOR_BTNTEXT, COLOR_GRAYTEXT, COLOR_WINDOW, COLOR_WINDOWTEXT, CreateFontIndirectW,
    DT_CENTER, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DrawFocusRect, DrawTextW, FillRect, FrameRect, GetSysColor,
    GetSysColorBrush, HDC, HFONT, SetBkColor, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::Security::{WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType, WriteFile};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::SystemServices::SS_NOPREFIX;
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThread, GetThreadDescription};
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_NOFOCUSRECT, ODS_SELECTED};
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_SYSTEM_AWARE, GetDpiForSystem, SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, BS_OWNERDRAW, CreateWindowExW, DefWindowProcW, DispatchMessageW, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_READONLY, EnableMenuItem, GWLP_USERDATA, GetMessageW, GetSystemMenu, GetWindowLongPtrW, HMENU, HWND_NOTOPMOST,
    HWND_TOPMOST, IDC_ARROW, IsDialogMessageW, IsWindowVisible, LoadCursorW, MF_BYCOMMAND, MF_GRAYED, MSG,
    NONCLIENTMETRICSW, PostQuitMessage, RegisterClassExW, SC_CLOSE, SPI_GETNONCLIENTMETRICS, SPI_GETWORKAREA,
    SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SendMessageW, SetTimer, SetWindowLongPtrW, SetWindowPos,
    SetWindowTextW, ShowWindow, SystemParametersInfoW, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_ACTIVATE,
    WM_CLOSE, WM_COMMAND, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DRAWITEM, WM_SETFONT, WM_TIMER, WNDCLASSEXW,
    WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_TOPMOST, WS_MINIMIZEBOX, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use super::acl::SidBuf;
use super::handle::{OwnedHandle, OwnedLocalAlloc, to_wide_null, wide_ptr_to_string};
use super::update::awake_ms;

/// How often the process looks for its handle, and how long (`WU-86`).
const LOOKS: u32 = 200;
const LOOK_EVERY: Duration = Duration::from_millis(50);
/// How long after it came up the window takes no click (`WU-132`).
const TAKES_NO_CLICK_MS: u64 = 1_500;
const TICK_MS: u32 = 250;

/// The buttons. 1 and 2 are what Windows sends for the enter and the escape key, and mean nothing here.
const SNOOZE: usize = 101;
const RESTART: usize = 102;

const WIDTH: i32 = 460;
const MARGIN: i32 = 20;

/// Runs notice mode. `false` if it showed nothing.
pub fn run(args: &[String]) -> bool {
    let [argument] = args else { return false };
    let Ok((id, content)) = NoticeContent::from_argument(argument) else { return false };
    if !is_in_a_users_session() {
        return false;
    }
    let Some(pipe) = wait_for_pipe() else { return false };
    show(&Window::new(id, content, pipe)).is_some()
}

/// `WU-84`: no window of this program ever belongs to a service.
fn is_in_a_users_session() -> bool {
    let mut session = 0;
    // SAFETY: `session` is a valid out-pointer.
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
    let Ok(user) = SidBuf::current_process_user() else { return false };
    let is_no_service = [WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid]
        .into_iter()
        .all(|known| SidBuf::well_known(known).is_ok_and(|sid| !sid.equals(user.as_psid())));
    ok != 0 && session != 0 && is_no_service
}

/// Reads the description of this thread, which is the main one, until it names a handle (`WU-86`).
fn wait_for_pipe() -> Option<OwnedHandle> {
    for _ in 0..LOOKS {
        if let Some(value) = own_description().as_deref().and_then(handle_from_description) {
            let raw: HANDLE = ptr::with_exposed_provenance_mut(usize::try_from(value).ok()?);
            // SAFETY: asks what a handle of this process is. A value that is none gets an answer that is not *pipe*.
            let is_pipe = unsafe { GetFileType(raw) } == FILE_TYPE_PIPE;
            return if is_pipe { OwnedHandle::new(raw) } else { None };
        }
        thread::sleep(LOOK_EVERY);
    }
    None
}

fn own_description() -> Option<String> {
    let mut raw = ptr::null_mut();
    // SAFETY: a pseudo-handle, and a valid out-pointer. Windows allocates the text, which `OwnedLocalAlloc` frees.
    let result = unsafe { GetThreadDescription(GetCurrentThread(), &mut raw) };
    let text = OwnedLocalAlloc::new(raw.cast::<c_void>())?;
    // SAFETY: the text ends with a zero.
    if result < 0 { None } else { unsafe { wide_ptr_to_string(text.as_ptr().cast::<u16>(), 128) } }
}

/// The window and what belongs to it. Its procedure gets this through the window's user data.
struct Window {
    id: NoticeId,
    content: NoticeContent,
    message: String,
    pipe: OwnedHandle,
    countdown: Cell<Option<Countdown>>,
    left: Cell<u32>,
    /// When it came up last, in awake time.
    up_ms: Cell<u64>,
    answer: Cell<Option<Answer>>,
    are_buttons_on: Cell<bool>,
    parts: Cell<Parts>,
}

/// The parts that change.
#[derive(Clone, Copy)]
struct Parts {
    time: HWND,
    status: HWND,
    buttons: [HWND; 2],
}

impl Default for Parts {
    fn default() -> Self {
        Self { time: ptr::null_mut(), status: ptr::null_mut(), buttons: [ptr::null_mut(); 2] }
    }
}

fn now_ms() -> u64 {
    awake_ms().unwrap_or(0)
}

fn set_text(window: HWND, text: &str) {
    if let Ok(text) = to_wide_null(text) {
        // SAFETY: a window of this thread, or none, and a text that ends with a zero.
        unsafe { SetWindowTextW(window, text.as_ptr()) };
    }
}

/// The heading: the time that is left, or what the third notice says instead (`WU-157`).
fn heading(content: &NoticeContent) -> String {
    match content.kind {
        NoticeKind::Accepted => "This PC may restart at any moment.".to_owned(),
        NoticeKind::Policy | NoticeKind::Operator => Countdown::words(content.seconds),
    }
}

/// A length of time as a button says it.
fn length(minutes: u32) -> String {
    match (minutes / 60, minutes % 60) {
        (1, 0) => "1 hour".to_owned(),
        (hours, 0) => format!("{hours} hours"),
        _ => format!("{minutes} minutes"),
    }
}

impl Window {
    fn new(id: NoticeId, content: NoticeContent, pipe: OwnedHandle) -> Self {
        Self {
            id,
            // An edit control starts a line at a carriage return and a line feed.
            message: plain_message(&content.message).replace('\n', "\r\n"),
            left: Cell::new(content.seconds),
            content,
            pipe,
            countdown: Cell::new(None),
            up_ms: Cell::new(0),
            answer: Cell::new(None),
            are_buttons_on: Cell::new(false),
            parts: Cell::default(),
        }
    }

    /// Says something to the service. `false` if nobody listens.
    fn say(&self, said: Said) -> bool {
        let message = said.message(self.id);
        let mut written = 0;
        // SAFETY: the pipe is open for writing, and the message has the length that is named.
        let ok = unsafe {
            WriteFile(
                self.pipe.raw(),
                message.as_ptr(),
                u32::try_from(message.len()).unwrap_or(0),
                &mut written,
                ptr::null_mut(),
            )
        };
        ok != 0
    }

    /// Brings the window up without taking the keyboard (`WU-132`).
    fn come_up(&self, window: HWND) {
        self.up_ms.set(now_ms());
        // SAFETY: our own window.
        unsafe {
            ShowWindow(window, SW_SHOWNOACTIVATE);
            SetWindowPos(window, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        }
    }

    /// The third notice was clicked, so it was seen. From now on it is a window like any other (`WU-157`). Doing that at
    /// once would put it behind the window in which somebody works, where nobody sees it.
    fn was_touched(window: HWND) {
        // SAFETY: our own window.
        unsafe { SetWindowPos(window, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE) };
    }

    fn tick(&self, window: HWND) {
        let Some(countdown) = self.countdown.get() else { return };
        let left = countdown.left(now_ms());
        let before = self.left.replace(left);
        if before != left {
            let words = Countdown::words(left);
            set_text(self.parts.get().time, &words);
            set_text(window, &words);
        }
        if Countdown::comes_back(before, left) {
            self.come_up(window);
        }
        self.set_buttons();
    }

    /// The buttons work while there is something to answer, and not right after the window came up (`WU-132`).
    fn set_buttons(&self) {
        let is_settled = now_ms().saturating_sub(self.up_ms.get()) >= TAKES_NO_CLICK_MS;
        let on = is_settled && self.answer.get().is_none() && self.left.get() > 0;
        if self.are_buttons_on.replace(on) != on {
            for button in self.parts.get().buttons {
                // SAFETY: a window of this thread, or none.
                unsafe { EnableWindow(button, i32::from(on)) };
            }
        }
    }

    fn press(&self, button: usize) {
        let answer = match button {
            SNOOZE => Answer::Snooze,
            RESTART => Answer::RestartNow,
            _ => return,
        };
        self.set_buttons();
        if !self.are_buttons_on.get() || !self.content.offers(answer) {
            return;
        }
        self.answer.set(Some(answer));
        let words = match (self.say(Said::Answer(answer)), answer) {
            (true, Answer::Snooze) => "Your answer was sent: later.",
            (true, Answer::RestartNow) => {
                "Your answer was sent: restart now. This PC restarts when everybody who is signed in agrees, or when the time \
                 is over."
            }
            (false, _) => "Your answer could not be sent.",
        };
        set_text(self.parts.get().status, words);
        self.set_buttons();
    }

    /// Draws a button in the colours that the user has chosen.
    fn draw_button(&self, item: &DRAWITEMSTRUCT) {
        let button = if item.CtlID as usize == SNOOZE { self.snooze_words() } else { "Restart now".to_owned() };
        let Ok(text) = to_wide_null(&button) else { return };
        let is = |state: u32| item.itemState & state != 0;
        let mut area = item.rcItem;
        // SAFETY: the device context and the rectangle are Windows' own for this message, and the text ends with a zero.
        unsafe {
            FillRect(item.hDC, &area, GetSysColorBrush(COLOR_BTNFACE));
            FrameRect(item.hDC, &area, GetSysColorBrush(if is(ODS_SELECTED) { COLOR_BTNTEXT } else { COLOR_3DSHADOW }));
            SetBkMode(item.hDC, TRANSPARENT.cast_signed());
            SetTextColor(item.hDC, GetSysColor(if is(ODS_DISABLED) { COLOR_GRAYTEXT } else { COLOR_BTNTEXT }));
            DrawTextW(item.hDC, text.as_ptr(), -1, &mut area, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            if is(ODS_FOCUS) && !is(ODS_NOFOCUSRECT) {
                let inner = RECT {
                    left: item.rcItem.left + 3,
                    top: item.rcItem.top + 3,
                    right: item.rcItem.right - 3,
                    bottom: item.rcItem.bottom - 3,
                };
                DrawFocusRect(item.hDC, &inner);
            }
        }
    }

    fn snooze_words(&self) -> String {
        format!("Snooze for {}", length(self.content.snooze_minutes))
    }
}

/// Puts the parts one below the other.
struct Layout {
    window: HWND,
    dpi: i32,
    y: i32,
    font: HFONT,
}

impl Layout {
    const fn scale(&self, length: i32) -> i32 {
        length * self.dpi / 96
    }

    fn part(
        &self,
        class: &str,
        text: &str,
        style: WINDOW_STYLE,
        id: usize,
        area: [i32; 4],
        font: HFONT,
    ) -> Option<HWND> {
        let (class, text) = (to_wide_null(class).ok()?, to_wide_null(text).ok()?);
        let [x, y, width, height] = area.map(|length| self.scale(length));
        // SAFETY: a system class, texts that end with a zero, and our own window as the parent. The number of a child window
        // is passed as its menu.
        let part = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                text.as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                x,
                y,
                width,
                height,
                self.window,
                ptr::without_provenance_mut::<c_void>(id) as HMENU,
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if part.is_null() {
            return None;
        }
        // SAFETY: the font lives as long as the process.
        unsafe { SendMessageW(part, WM_SETFONT, font.expose_provenance(), 1) };
        Some(part)
    }

    /// Fixed text over the whole width.
    fn text(&mut self, text: &str, height: i32, font: HFONT) -> Option<HWND> {
        let part = self.part("STATIC", text, SS_NOPREFIX, 0, [MARGIN, self.y, WIDTH - 2 * MARGIN, height], font);
        self.y += height + 8;
        part
    }
}

/// The font of the user's dialogs, and a larger one.
fn fonts() -> Option<(HFONT, HFONT)> {
    // SAFETY: a plain structure for which zeros are valid.
    let mut metrics: NONCLIENTMETRICSW = unsafe { mem::zeroed() };
    metrics.cbSize = u32::try_from(size_of::<NONCLIENTMETRICSW>()).ok()?;
    // SAFETY: `metrics` has the size that it names.
    let ok = unsafe {
        SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, metrics.cbSize, ptr::from_mut(&mut metrics).cast::<c_void>(), 0)
    };
    if ok == 0 {
        return None;
    }
    let plain = metrics.lfMessageFont;
    let mut large = plain;
    large.lfHeight = plain.lfHeight * 3 / 2;
    large.lfWeight = 600;
    // SAFETY: both describe a font that Windows itself gave.
    let fonts = unsafe { (CreateFontIndirectW(&plain), CreateFontIndirectW(&large)) };
    (!fonts.0.is_null() && !fonts.1.is_null()).then_some(fonts)
}

/// Makes the window, says that it is shown, and lives until the service ends the process.
fn show(notice: &Window) -> Option<()> {
    // SAFETY: called before the process has any window.
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE) };
    let class = to_wide_null("OwnRMMNotice").ok()?;
    // SAFETY: a plain structure for which zeros are valid.
    let mut kind: WNDCLASSEXW = unsafe { mem::zeroed() };
    kind.cbSize = u32::try_from(size_of::<WNDCLASSEXW>()).ok()?;
    kind.lpfnWndProc = Some(on_message);
    kind.lpszClassName = class.as_ptr();
    // SAFETY: the module of this program, the arrow of Windows, and a brush that nobody frees.
    unsafe {
        kind.hInstance = GetModuleHandleW(ptr::null());
        kind.hCursor = LoadCursorW(ptr::null_mut(), IDC_ARROW);
        kind.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
    }
    let (style, above): (WINDOW_STYLE, WINDOW_EX_STYLE) = (WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, WS_EX_TOPMOST);
    let title = to_wide_null(&heading(&notice.content)).ok()?;
    // SAFETY: the class and the title end with a zero and live for the calls. `notice` outlives the window: this function
    // does not return while there is one.
    let window = unsafe {
        if RegisterClassExW(&kind) == 0 {
            return None;
        }
        CreateWindowExW(
            above,
            class.as_ptr(),
            title.as_ptr(),
            style,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            kind.hInstance,
            ptr::null(),
        )
    };
    if window.is_null() {
        return None;
    }
    // SAFETY: our own window, whose procedure reads this value alone.
    unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, ptr::from_ref(notice).expose_provenance().cast_signed()) };
    let height = build(notice, window)?;
    place(window, height, style, above)?;
    let has_time = notice.content.kind != NoticeKind::Accepted;
    notice.countdown.set(has_time.then(|| Countdown::new(notice.content.seconds, now_ms())));
    notice.come_up(window);
    // SAFETY: our own window.
    unsafe {
        if has_time {
            EnableMenuItem(GetSystemMenu(window, 0), SC_CLOSE, MF_BYCOMMAND | MF_GRAYED);
        }
        if IsWindowVisible(window) == 0 || SetTimer(window, 1, TICK_MS, None) == 0 {
            return None;
        }
    }
    if !notice.say(Said::Shown) {
        return None;
    }
    // SAFETY: a plain structure for which zeros are valid.
    let mut message: MSG = unsafe { mem::zeroed() };
    // SAFETY: `message` is a valid out-pointer, and the messages are for the windows of this thread.
    unsafe {
        while GetMessageW(&mut message, ptr::null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(window, &message) == 0 {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
    Some(())
}

/// Fills the window, and gives the height of what is in it.
fn build(notice: &Window, window: HWND) -> Option<i32> {
    let (plain, large) = fonts()?;
    // SAFETY: only asks.
    let dpi = unsafe { GetDpiForSystem() };
    let mut layout = Layout { window, dpi: i32::try_from(dpi).ok()?, y: MARGIN, font: plain };
    let time = layout.text(&heading(&notice.content), 28, large)?;
    let why = match notice.content.kind {
        NoticeKind::Policy => "Windows updates need a restart to finish.",
        NoticeKind::Operator => "Your administrator has asked for a restart of this PC.",
        NoticeKind::Accepted => "Windows was asked to restart this PC and has not done it yet.",
    };
    layout.text(&format!("{why} Save your work and close your programs."), 36, plain)?;
    if !notice.message.is_empty() {
        // `WU-132`: the text of the policy stands apart, under words of our own, and scrolls inside its frame.
        layout.text("Message from your administrator:", 18, plain)?;
        let style = WS_BORDER | WS_VSCROLL | WS_TABSTOP | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL).cast_unsigned();
        layout.part("EDIT", &notice.message, style, 0, [MARGIN, layout.y, WIDTH - 2 * MARGIN, 84], layout.font)?;
        layout.y += 84 + 12;
    }
    layout.text("This notice never asks for a password.", 18, plain)?;
    if notice.content.kind == NoticeKind::Accepted {
        // It has no button, and whoever has read it can close it.
        notice.parts.set(Parts { time, ..Parts::default() });
        return Some(layout.scale(layout.y + MARGIN));
    }
    let status = layout.text("", 52, plain)?;
    let style = WS_TABSTOP | BS_OWNERDRAW.cast_unsigned();
    let restart = [WIDTH - MARGIN - 130, layout.y, 130, 32];
    let snooze = [WIDTH - MARGIN - 130 - 10 - 190, layout.y, 190, 32];
    let snooze = if notice.content.offers(Answer::Snooze) {
        layout.part("BUTTON", &notice.snooze_words(), style, SNOOZE, snooze, plain)?
    } else {
        ptr::null_mut()
    };
    let restart = layout.part("BUTTON", "Restart now", style, RESTART, restart, plain)?;
    // SAFETY: windows of this thread, or none. They are off until the window has been up for a moment.
    unsafe {
        EnableWindow(snooze, 0);
        EnableWindow(restart, 0);
    }
    notice.parts.set(Parts { time, status, buttons: [snooze, restart] });
    Some(layout.scale(layout.y + 32 + MARGIN))
}

/// Puts the window in the middle of the screen, above the others.
fn place(window: HWND, height: i32, style: WINDOW_STYLE, above: WINDOW_EX_STYLE) -> Option<()> {
    // SAFETY: only asks.
    let dpi = i32::try_from(unsafe { GetDpiForSystem() }).ok()?;
    let mut frame = RECT { left: 0, top: 0, right: WIDTH * dpi / 96, bottom: height };
    let mut screen = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    // SAFETY: both rectangles are valid out-pointers, and the window is our own.
    let ok = unsafe {
        AdjustWindowRectEx(&mut frame, style, 0, above) != 0
            && SystemParametersInfoW(SPI_GETWORKAREA, 0, ptr::from_mut(&mut screen).cast::<c_void>(), 0) != 0
            && {
                let (width, height) = (frame.right - frame.left, frame.bottom - frame.top);
                let x = screen.left + (screen.right - screen.left - width) / 2;
                let y = screen.top + (screen.bottom - screen.top - height) / 2;
                SetWindowPos(window, HWND_TOPMOST, x.max(0), y.max(0), width, height, SWP_NOACTIVATE) != 0
            }
    };
    ok.then_some(())
}

/// The window's procedure.
unsafe extern "system" fn on_message(window: HWND, message: u32, first: WPARAM, second: LPARAM) -> LRESULT {
    // SAFETY: the value is 0, or the `Window` that `show` keeps alive for as long as there is a window. Only this thread
    // uses it, and it changes only through cells.
    let notice = unsafe {
        let raw = GetWindowLongPtrW(window, GWLP_USERDATA).cast_unsigned();
        ptr::with_exposed_provenance::<Window>(raw).as_ref()
    };
    let Some(notice) = notice else {
        // SAFETY: passes on what Windows gave.
        return unsafe { DefWindowProcW(window, message, first, second) };
    };
    match message {
        // Another program of this user can send these too. Then it is that user's answer (`WU-135`).
        WM_COMMAND => notice.press(first & 0xFFFF),
        WM_TIMER => notice.tick(window),
        // The low half is 0 when it loses the keyboard. It never takes it by itself.
        WM_ACTIVATE if notice.content.kind == NoticeKind::Accepted && first & 0xFFFF != 0 => {
            Window::was_touched(window)
        }
        // `WU-157`: whoever has read the third notice can close it.
        // SAFETY: ends the loop of this thread, and with it the process.
        WM_CLOSE if notice.content.kind == NoticeKind::Accepted => unsafe { PostQuitMessage(0) },
        // `WU-132`: any other goes when the service says so.
        WM_CLOSE => {}
        WM_DRAWITEM => {
            // The pointer is only good in a message of Windows itself, which comes from this thread's own button.
            // SAFETY: Windows gives a structure that is valid for this message.
            if let Some(item) =
                unsafe { ptr::with_exposed_provenance::<DRAWITEMSTRUCT>(second.cast_unsigned()).as_ref() }
            {
                notice.draw_button(item);
            }
            return 1;
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
            let context: HDC = ptr::with_exposed_provenance_mut(first);
            // SAFETY: the device context of the part that is about to be drawn, and a brush that nobody frees.
            return unsafe {
                SetTextColor(context, GetSysColor(COLOR_WINDOWTEXT));
                SetBkColor(context, GetSysColor(COLOR_WINDOW));
                GetSysColorBrush(COLOR_WINDOW).expose_provenance().cast_signed()
            };
        }
        // SAFETY: passes on what Windows gave.
        _ => return unsafe { DefWindowProcW(window, message, first, second) },
    }
    0
}
