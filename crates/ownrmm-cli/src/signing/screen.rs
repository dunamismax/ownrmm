//! The terminal: printing in pages, and asking (`SI-45`, item 4; `SI-46`, item 1; `SI-50`).

use std::io::{self, IsTerminal, Write};
use std::time::Duration;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, poll, read};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, size};
use zeroize::Zeroizing;

use super::text::Row;

/// The smallest window the tool goes on in.
pub const LEAST_COLUMNS: usize = 60;
/// The fewest lines of it.
pub const LEAST_ROWS: usize = 15;
/// The longest line it writes, however wide the window is.
const MOST_COLUMNS: usize = 120;
/// How long the input has to be silent before a question is asked.
const QUIET: Duration = Duration::from_millis(100);
/// The longest answer to any question.
const ANSWER_CHARACTERS: usize = 4096;

/// Why the tool goes no further.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Whoever sits there left.
    Left,
    /// The window is too small to show everything (`SI-46`).
    SmallWindow,
    /// The terminal did not answer.
    Terminal,
}

impl From<io::Error> for Stop {
    fn from(_: io::Error) -> Self {
        Self::Terminal
    }
}

/// An answer, or more input than an answer.
#[derive(Clone, PartialEq, Eq)]
pub enum Typed {
    /// What was typed, up to the Enter key. It is wiped when it is no longer used: it can be a passphrase.
    Text(Zeroizing<String>),
    /// More came right behind the Enter key, as a paste does, or something that is no part of an answer: a key
    /// that writes nothing, or more than [`ANSWER_CHARACTERS`]. Nothing of it is used.
    More,
}

impl std::fmt::Debug for Typed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if matches!(self, Self::More) { "More" } else { "Text(..)" })
    }
}

/// What a pause between two pages is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// The next page.
    Page,
    /// Everything that is left, without a pause.
    Rest,
}

/// Where the tool shows and asks. The program has one, [`Terminal`]; the tests have another.
pub trait Screen {
    /// The columns and the lines of the window, now.
    fn size(&self) -> Result<(usize, usize), Stop>;
    /// Prints one line.
    fn print(&mut self, line: &str) -> Result<(), Stop>;
    /// Asks a question, after throwing away whatever was typed ahead. `hidden` shows nothing of the answer.
    fn ask(&mut self, question: &str, hidden: bool) -> Result<Typed, Stop>;
    /// Waits between two pages, after throwing away whatever was typed ahead.
    fn turn(&mut self) -> Result<Turn, Stop>;
    /// Whether whoever sits there asked to stop since the last question. It waits for nothing, and forgets the rest of
    /// what was typed.
    fn left(&mut self) -> Result<bool, Stop>;
}

/// Stops when whoever sits there asked to while the tool was at work (`SI-50`, item 5).
pub fn go_on(screen: &mut dyn Screen) -> Result<(), Stop> {
    if screen.left()? { Err(Stop::Left) } else { Ok(()) }
}

/// What is said when an answer is thrown away.
const NOT_ONE_ANSWER: &str = "That was more than one answer, too long, or held a key that writes nothing, like Tab or an arrow. Nothing was used. \
     Type it again.";

/// Asks until there is one answer and nothing behind it, without the spaces around it.
pub fn ask(screen: &mut dyn Screen, question: &str) -> Result<String, Stop> {
    loop {
        match screen.ask(question, false)? {
            Typed::Text(text) => return Ok(text.trim().to_owned()),
            Typed::More => screen.print(NOT_ONE_ANSWER)?,
        }
    }
}

/// Asks for something that is not shown, and keeps every character of it.
pub fn ask_hidden(screen: &mut dyn Screen, question: &str) -> Result<Zeroizing<String>, Stop> {
    loop {
        match screen.ask(question, true)? {
            Typed::Text(text) => return Ok(text),
            Typed::More => screen.print(NOT_ONE_ANSWER)?,
        }
    }
}

/// Asks a question whose answer is yes or no. Nothing but `yes` is a yes.
pub fn agrees(screen: &mut dyn Screen, question: &str) -> Result<bool, Stop> {
    Ok(ask(screen, &format!("{question} Type yes or no: "))?.eq_ignore_ascii_case("yes"))
}

/// The columns to write in, when the window is large enough.
fn columns_and_rows(screen: &dyn Screen) -> Result<(usize, usize), Stop> {
    let (columns, rows) = screen.size()?;
    if columns < LEAST_COLUMNS || rows < LEAST_ROWS {
        return Err(Stop::SmallWindow);
    }
    // One column less than the window: some terminals break a line that fills its last column.
    Ok(((columns - 1).min(MOST_COLUMNS), rows))
}

/// Prints all of `rows`, a page at a time, and returns only when the last line was shown.
pub fn show(screen: &mut dyn Screen, rows: &[Row]) -> Result<(), Stop> {
    let mut on_page = 0;
    let mut rest = false;
    for row in rows {
        // The window may have changed since the last row.
        let (mut columns, mut height) = columns_and_rows(screen)?;
        let mut lines = row.lines(columns);
        let mut next = 0;
        while let Some(line) = lines.get(next) {
            // One line of the last page stays, and one is for the question.
            if !rest && on_page + 2 >= height {
                rest = screen.turn()? == Turn::Rest;
                on_page = 0;
                let old = columns;
                (columns, height) = columns_and_rows(screen)?;
                if columns != old {
                    // The rest of this row was broken for another window: the row is shown again, whole.
                    lines = row.lines(columns);
                    next = 0;
                }
                continue;
            }
            screen.print(line)?;
            on_page += 1;
            next += 1;
        }
    }
    Ok(())
}

/// [`show`], and then one more pause, also when the rest was asked for at once. What comes next pushes the last page
/// away, so it waits until somebody has said that they have read it (`SI-46`, item 1).
pub fn show_and_wait(screen: &mut dyn Screen, rows: &[Row]) -> Result<(), Stop> {
    show(screen, rows)?;
    screen.turn().map(|_| ())
}

/// The window this program runs in. From the first moment to the last the terminal itself echoes nothing: what is
/// typed while the tool works, a passphrase for one, never appears. Dropped, also by a panic, it puts the terminal back.
pub struct Terminal(());

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
    }
}

impl Terminal {
    /// The terminal, or `None` when the program's input or output is not one (`SI-50`, item 1).
    pub fn new() -> Option<Self> {
        let is_one = io::stdin().is_terminal() && io::stdout().is_terminal();
        (is_one && enable_raw_mode().is_ok()).then_some(Self(()))
    }
}

/// Where the keys come from: the terminal, or a test.
trait Keys {
    /// Whether an event comes within this time.
    fn poll(&mut self, wait: Duration) -> io::Result<bool>;
    /// The next event.
    fn read(&mut self) -> io::Result<Event>;
}

/// The keys of the terminal this program runs in.
struct Keyboard;

impl Keys for Keyboard {
    fn poll(&mut self, wait: Duration) -> io::Result<bool> {
        poll(wait)
    }

    fn read(&mut self) -> io::Result<Event> {
        read()
    }
}

/// Reads and forgets whatever is waiting, until nothing has come for [`QUIET`]. `true` when there was something. A key
/// that stops the tool stops it here too: while the tool worked, nobody read it.
fn discard(keys: &mut dyn Keys) -> Result<bool, Stop> {
    let mut found = false;
    while keys.poll(QUIET)? {
        // A key that is let go, or a window that changes, is no input.
        if let Some(key) = pressed(&keys.read()?) {
            if leaves(key) {
                return Err(Stop::Left);
            }
            found = true;
        }
    }
    Ok(found)
}

/// [`Screen::left`].
fn asked_to_leave(keys: &mut dyn Keys) -> Result<bool, Stop> {
    while keys.poll(Duration::ZERO)? {
        if pressed(&keys.read()?).is_some_and(leaves) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The key of an event, if it is one that was pressed.
fn pressed(event: &Event) -> Option<&KeyEvent> {
    match event {
        Event::Key(key) if key.kind != KeyEventKind::Release => Some(key),
        _ => None,
    }
}

/// Whether a letter came with the control key. With the Alt key as well it is AltGr, and an ordinary letter.
fn is_control(key: &KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && !key.modifiers.contains(KeyModifiers::ALT)
}

fn leaves(key: &KeyEvent) -> bool {
    key.code == KeyCode::Esc || (is_control(key) && matches!(key.code, KeyCode::Char('c' | 'd' | 'z')))
}

impl Screen for Terminal {
    fn size(&self) -> Result<(usize, usize), Stop> {
        let (columns, rows) = size()?;
        Ok((usize::from(columns), usize::from(rows)))
    }

    fn print(&mut self, line: &str) -> Result<(), Stop> {
        let mut out = io::stdout().lock();
        // The terminal is in raw mode: a line feed alone would not go back to the first column.
        write!(out, "{line}\r\n")?;
        out.flush()?;
        Ok(())
    }

    fn ask(&mut self, question: &str, hidden: bool) -> Result<Typed, Stop> {
        answer(&mut Keyboard, &mut io::stdout().lock(), question, hidden)
    }

    fn turn(&mut self) -> Result<Turn, Stop> {
        turned(&mut Keyboard, &mut io::stdout().lock())
    }

    fn left(&mut self) -> Result<bool, Stop> {
        asked_to_leave(&mut Keyboard)
    }
}

/// [`Screen::ask`].
fn answer(keys: &mut dyn Keys, out: &mut dyn Write, question: &str, hidden: bool) -> Result<Typed, Stop> {
    discard(keys)?;
    write!(out, "{question}")?;
    out.flush()?;
    // As large as it can get, so that it never moves and leaves a copy behind.
    let mut answer = Zeroizing::new(String::with_capacity(4 * ANSWER_CHARACTERS));
    let mut spoiled = false;
    loop {
        let event = keys.read()?;
        let Some(key) = pressed(&event) else { continue };
        if leaves(key) {
            write!(out, "\r\n")?;
            return Err(Stop::Left);
        }
        match key.code {
            KeyCode::Enter => break,
            KeyCode::Backspace => {
                if answer.pop().is_some() && !hidden {
                    // What is not ASCII is echoed as one question mark, so every character takes one column.
                    write!(out, "\u{8} \u{8}")?;
                }
            }
            // A pasted line feed comes as Ctrl-J.
            KeyCode::Char(letter)
                if is_control(key) || letter.is_control() || answer.chars().count() >= ANSWER_CHARACTERS =>
            {
                spoiled = true;
            }
            KeyCode::Char(letter) => {
                answer.push(letter);
                if !hidden {
                    write!(out, "{}", if letter.is_ascii() { letter } else { '?' })?;
                }
            }
            // These change no text, and nobody means one by them.
            KeyCode::CapsLock | KeyCode::NumLock | KeyCode::ScrollLock | KeyCode::Modifier(_) | KeyCode::Null => {}
            // Whoever presses Left, Delete or Tab means to change the answer. This tool does not do it, so what it has
            // is not what they mean. That is never left out in silence.
            _ => spoiled = true,
        }
        out.flush()?;
    }
    write!(out, "\r\n")?;
    out.flush()?;
    let more = discard(keys)?;
    Ok(if more || spoiled { Typed::More } else { Typed::Text(answer) })
}

/// [`Screen::turn`].
fn turned(keys: &mut dyn Keys, out: &mut dyn Write) -> Result<Turn, Stop> {
    discard(keys)?;
    write!(out, "-- Enter: go on.  a: all the rest.  q: stop, sign nothing. --")?;
    out.flush()?;
    let turn = loop {
        let event = keys.read()?;
        let Some(key) = pressed(&event) else { continue };
        let turn = match key.code {
            _ if leaves(key) => break Err(Stop::Left),
            KeyCode::Char('q' | 'Q') if !is_control(key) => break Err(Stop::Left),
            KeyCode::Char('a' | 'A') if !is_control(key) => Some(Turn::Rest),
            KeyCode::Enter | KeyCode::Char(' ') | KeyCode::PageDown | KeyCode::Down if !is_control(key) => {
                Some(Turn::Page)
            }
            _ => None,
        };
        // A key with more behind it is a paste, and turns nothing (`SI-45`, item 4). What comes behind a key that means
        // nothing here is thrown away as well: the last key of a paste stands alone too.
        match (discard(keys), turn) {
            (Ok(false), Some(turn)) => break Ok(turn),
            (Ok(_), _) => {}
            (Err(stop), _) => break Err(stop),
        }
    };
    // The question's line is cleared for the text that goes on.
    write!(out, "\r{}\r", " ".repeat(66))?;
    if turn.is_err() {
        write!(out, "\r\n")?;
    }
    out.flush()?;
    turn
}

#[cfg(test)]
pub mod scripted {
    //! A screen that a test writes the answers for.

    use std::collections::VecDeque;

    use super::*;

    /// One thing that whoever sits there does.
    #[derive(Debug, Clone)]
    pub enum Does {
        /// Types this at a question that shows it.
        Types(&'static str),
        /// Types a text made by the test.
        TypesOwned(String),
        /// Types this at a question that hides it.
        Hides(&'static str),
        /// Pastes more than one line at any question.
        Pastes,
        /// Turns a page.
        Turns(Turn),
        /// Leaves.
        Leaves,
    }

    /// The screen: everything that was printed, and every question.
    pub struct Scripted {
        pub size: (usize, usize),
        pub does: VecDeque<Does>,
        pub lines: Vec<String>,
        pub questions: Vec<String>,
        pub turns: usize,
        /// Pages are turned without a script.
        pub turns_by_itself: bool,
        /// The window's size after the first page.
        pub shrinks_to: Option<(usize, usize)>,
        pub lines_at_shrink: usize,
        /// Asks to stop, while the tool works, once this was shown or asked.
        pub leaves_after: Option<&'static str>,
        /// Fails `print` with this [`Stop`] when a printed line contains this text.
        pub fail_print_on: Option<(&'static str, Stop)>,
        /// Changes window size right after `ask` answers a question containing this text.
        pub shrink_after_question: Option<(&'static str, (usize, usize))>,
    }

    impl Scripted {
        pub fn new(does: impl IntoIterator<Item = Does>) -> Self {
            Self {
                size: (100, 40),
                does: does.into_iter().collect(),
                lines: Vec::new(),
                questions: Vec::new(),
                turns: 0,
                turns_by_itself: true,
                shrinks_to: None,
                lines_at_shrink: 0,
                leaves_after: None,
                fail_print_on: None,
                shrink_after_question: None,
            }
        }

        pub fn text(&self) -> String {
            self.lines.join("\n")
        }
    }

    impl Screen for Scripted {
        fn size(&self) -> Result<(usize, usize), Stop> {
            Ok(self.size)
        }

        fn print(&mut self, line: &str) -> Result<(), Stop> {
            assert!(!line.chars().any(char::is_control), "a control character reached the screen: {line:?}");
            if let Some((needle, stop)) = self.fail_print_on
                && line.contains(needle)
            {
                return Err(stop);
            }
            self.lines.push(line.to_owned());
            Ok(())
        }

        fn ask(&mut self, question: &str, hidden: bool) -> Result<Typed, Stop> {
            assert!(!question.chars().any(char::is_control), "{question:?}");
            self.questions.push(question.to_owned());
            let answer = match self.does.pop_front() {
                Some(Does::Types(text)) if !hidden => Ok(Typed::Text(text.to_owned().into())),
                Some(Does::TypesOwned(text)) if !hidden => Ok(Typed::Text(text.into())),
                Some(Does::Hides(text)) if hidden => Ok(Typed::Text(text.to_owned().into())),
                Some(Does::Pastes) => Ok(Typed::More),
                Some(Does::Leaves) => Err(Stop::Left),
                other => panic!("{question:?} (hidden: {hidden}) met {other:?}\n{}", self.text()),
            };
            if answer.is_ok()
                && let Some((needle, new_size)) = self.shrink_after_question
                && question.contains(needle)
            {
                self.size = new_size;
            }
            answer
        }

        fn left(&mut self) -> Result<bool, Stop> {
            let mut seen = self.lines.iter().chain(&self.questions);
            Ok(self.leaves_after.is_some_and(|words| seen.any(|line| line.contains(words))))
        }

        fn turn(&mut self) -> Result<Turn, Stop> {
            self.turns += 1;
            if let Some(size) = self.shrinks_to.take() {
                (self.size, self.lines_at_shrink) = (size, self.lines.len());
            }
            if self.turns_by_itself {
                return Ok(Turn::Page);
            }
            match self.does.pop_front() {
                Some(Does::Turns(turn)) => Ok(turn),
                Some(Does::Leaves) => Err(Stop::Left),
                other => panic!("a pause met {other:?}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::scripted::{Does, Scripted};
    use super::*;

    fn rows(count: usize) -> Vec<Row> {
        (1..=count).map(|number| Row::own(format!("line {number}"))).collect()
    }

    #[test]
    fn si_46_a_long_text_stops_before_anything_scrolls_away() {
        let mut screen = Scripted::new([]);
        screen.size = (80, 20);
        show(&mut screen, &rows(100)).expect("shown");
        assert_eq!(screen.lines.len(), 100, "nothing is left out");
        // 18 lines on a page of 20: the first pause comes after 18 lines.
        assert_eq!(screen.turns, 5);
        // The rest at once, when asked for.
        let mut screen = Scripted::new([Does::Turns(Turn::Page), Does::Turns(Turn::Rest)]);
        (screen.size, screen.turns_by_itself) = ((80, 20), false);
        show(&mut screen, &rows(100)).expect("shown");
        assert_eq!((screen.lines.len(), screen.turns), (100, 2));
        // Leaving early is not having seen it.
        let mut screen = Scripted::new([Does::Turns(Turn::Page), Does::Leaves]);
        (screen.size, screen.turns_by_itself) = ((80, 20), false);
        assert_eq!(show(&mut screen, &rows(100)), Err(Stop::Left));
        assert_eq!(screen.lines.len(), 36);
    }

    #[test]
    fn si_46_a_line_that_takes_many_still_stops_at_the_page() {
        let mut screen = Scripted::new([]);
        screen.size = (60, 15);
        show(&mut screen, &[Row::after("     1 | ", "y".repeat(5_000))]).expect("shown");
        assert_eq!(screen.lines.len(), 100);
        assert_eq!(screen.turns, 7, "13 lines on a page");
    }

    #[test]
    fn si_46_the_last_page_waits_too_also_when_the_rest_was_asked_for() {
        for (lines, does, turns) in [(5, vec![Turn::Page], 1), (100, vec![Turn::Rest, Turn::Page], 2)] {
            let mut screen = Scripted::new(does.into_iter().map(Does::Turns));
            (screen.size, screen.turns_by_itself) = ((80, 20), false);
            assert_eq!(show_and_wait(&mut screen, &rows(lines)), Ok(()));
            assert_eq!((screen.lines.len(), screen.turns), (lines, turns));
        }
        let mut screen = Scripted::new([Does::Leaves]);
        screen.turns_by_itself = false;
        assert_eq!(show_and_wait(&mut screen, &rows(5)), Err(Stop::Left));
    }

    #[test]
    fn si_46_a_row_that_a_smaller_window_cuts_is_shown_again_whole() {
        let mut screen = Scripted::new([]);
        (screen.size, screen.shrinks_to) = ((120, 20), Some((70, 20)));
        show(&mut screen, &[Row::after("     1 | ", "y".repeat(5_000))]).expect("shown");
        let after = &screen.lines[screen.lines_at_shrink..];
        assert!(after.iter().all(|line| line.len() < 70), "a line is too wide for the new window");
        assert!(after[0].starts_with("     1 | "));
        assert_eq!(after.iter().map(|line| line.matches('y').count()).sum::<usize>(), 5_000);
    }

    #[test]
    fn si_46_a_window_that_is_too_small_is_refused() {
        for size in [(59, 40), (100, 14), (0, 0)] {
            let mut screen = Scripted::new([]);
            screen.size = size;
            assert_eq!(show(&mut screen, &rows(1)), Err(Stop::SmallWindow));
            assert!(screen.lines.is_empty());
        }
    }

    #[test]
    fn si_45_a_paste_answers_no_question() {
        let mut screen = Scripted::new([Does::Pastes, Does::Types(" K7QF-2MXD ")]);
        assert_eq!(ask(&mut screen, "Code: ").as_deref(), Ok("K7QF-2MXD"));
        assert!(screen.text().contains("Nothing was used"));
        let mut screen = Scripted::new([Does::Pastes, Does::Hides(" kept as typed ")]);
        assert_eq!(ask_hidden(&mut screen, "Secret: ").map(|text| text.to_string()).as_deref(), Ok(" kept as typed "));
        for (answer, yes) in [("yes", true), ("YES", true), ("y", false), ("", false), ("no", false)] {
            assert_eq!(agrees(&mut Scripted::new([Does::Types(answer)]), "Go on?"), Ok(yes));
        }
    }

    /// Keys that a test presses. `None` is a silence longer than [`QUIET`].
    struct Presses(std::collections::VecDeque<Option<Event>>);

    impl Keys for Presses {
        fn poll(&mut self, _: Duration) -> io::Result<bool> {
            match self.0.front() {
                Some(Some(_)) => Ok(true),
                Some(None) => {
                    self.0.pop_front();
                    Ok(false)
                }
                None => Ok(false),
            }
        }

        fn read(&mut self) -> io::Result<Event> {
            loop {
                match self.0.pop_front() {
                    Some(Some(event)) => return Ok(event),
                    Some(None) => {}
                    None => return Err(io::ErrorKind::UnexpectedEof.into()),
                }
            }
        }
    }

    const CTRL_C: (KeyCode, KeyModifiers) = (KeyCode::Char('c'), KeyModifiers::CONTROL);

    /// Texts and keys, each after a silence.
    fn presses(groups: &[&[(KeyCode, KeyModifiers)]]) -> Presses {
        let mut all = std::collections::VecDeque::from([None]);
        for group in groups {
            all.extend(group.iter().map(|(code, with)| Some(Event::Key(KeyEvent::new(*code, *with)))));
            all.push_back(None);
        }
        Presses(all)
    }

    fn plain(text: &str) -> Vec<(KeyCode, KeyModifiers)> {
        let key = |letter| if letter == '\n' { KeyCode::Enter } else { KeyCode::Char(letter) };
        text.chars().map(|letter| (key(letter), KeyModifiers::NONE)).collect()
    }

    #[test]
    fn si_45_a_key_that_writes_nothing_spoils_an_answer_and_is_never_left_out_in_silence() {
        let typed = |keys: &[(KeyCode, KeyModifiers)]| answer(&mut presses(&[keys]), &mut Vec::new(), "? ", true);
        let text = |text: &str| Ok(Typed::Text(text.to_owned().into()));
        assert_eq!(typed(&plain("abc\n")), text("abc"));
        let with = |key: KeyCode, with: KeyModifiers| [plain("ab"), vec![(key, with)], plain("c\n")].concat();
        assert_eq!(typed(&with(KeyCode::Backspace, KeyModifiers::NONE)), text("ac"));
        assert_eq!(typed(&with(KeyCode::CapsLock, KeyModifiers::NONE)), text("abc"));
        // AltGr and a letter is a letter.
        assert_eq!(typed(&with(KeyCode::Char('@'), KeyModifiers::CONTROL | KeyModifiers::ALT)), text("ab@c"));
        for key in [
            KeyCode::Tab,
            KeyCode::BackTab,
            KeyCode::Left,
            KeyCode::Right,
            KeyCode::Up,
            KeyCode::Home,
            KeyCode::Delete,
            KeyCode::Insert,
            KeyCode::F(1),
            KeyCode::Char('\u{1}'),
        ] {
            assert_eq!(typed(&with(key, KeyModifiers::NONE)), Ok(Typed::More), "{key:?}");
        }
        assert_eq!(typed(&with(KeyCode::Char('j'), KeyModifiers::CONTROL)), Ok(Typed::More));
        // Two lines at once are a paste, and what came before the question is no answer.
        assert_eq!(typed(&plain("one\ntwo\n")), Ok(Typed::More));
        let mut keys = presses(&[&plain("ahead\n"), &plain("asked\n")]);
        keys.0.pop_front();
        assert_eq!(answer(&mut keys, &mut Vec::new(), "? ", false), text("asked"));
        assert_eq!(
            typed(&plain(&format!("{}\n", "x".repeat(ANSWER_CHARACTERS)))),
            text(&"x".repeat(ANSWER_CHARACTERS))
        );
        assert_eq!(typed(&plain(&format!("{}\n", "x".repeat(ANSWER_CHARACTERS + 1)))), Ok(Typed::More));
    }

    #[test]
    fn si_45_a_paste_turns_no_page() {
        let turn = |groups: &[&[(KeyCode, KeyModifiers)]]| turned(&mut presses(groups), &mut Vec::new());
        assert_eq!(turn(&[&plain("\n")]), Ok(Turn::Page));
        assert_eq!(turn(&[&plain("a")]), Ok(Turn::Rest));
        assert_eq!(turn(&[&plain("cat file\nmore\n"), &plain("\n")]), Ok(Turn::Page), "the `a` of `cat` is no answer");
        assert_eq!(turn(&[&plain("\n\n\n"), &plain("q")]), Err(Stop::Left));
        assert_eq!(turn(&[&plain("a\n")]), Err(Stop::Terminal), "it still waits for one key");
        // Nor does its last key, whatever stands before it.
        for paste in ["hello\n", "xyza", "x ", "1a"] {
            assert_eq!(turn(&[&plain(paste)]), Err(Stop::Terminal), "{paste:?}");
        }
        assert_eq!(turn(&[&plain("x"), &plain("a")]), Ok(Turn::Rest), "a key by itself, after another");
    }

    #[test]
    fn si_50_a_key_that_stops_is_heard_whenever_it_was_pressed() {
        // While the tool worked, before a question.
        let mut keys = presses(&[&[CTRL_C]]);
        keys.0.pop_front();
        assert_eq!(answer(&mut keys, &mut Vec::new(), "? ", true), Err(Stop::Left));
        // Behind an answer, and behind a turned page.
        assert_eq!(
            answer(&mut presses(&[&[plain("x\n"), vec![CTRL_C]].concat()]), &mut Vec::new(), "? ", true),
            Err(Stop::Left)
        );
        assert_eq!(turned(&mut presses(&[&[plain("\n"), vec![CTRL_C]].concat()]), &mut Vec::new()), Err(Stop::Left));
        // With nothing asked. Other keys are forgotten.
        let look = |keys: &[(KeyCode, KeyModifiers)]| {
            let mut keys = presses(&[keys]);
            keys.0.pop_front();
            asked_to_leave(&mut keys)
        };
        assert_eq!(look(&[plain("abc"), vec![CTRL_C]].concat()), Ok(true));
        assert_eq!(look(&[(KeyCode::Esc, KeyModifiers::NONE)]), Ok(true));
        assert_eq!((look(&plain("abc\n")), look(&[])), (Ok(false), Ok(false)));
    }
}
