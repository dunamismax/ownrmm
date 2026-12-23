//! Making text safe to look at (`SI-47`). Everything the server sends goes through here before it is printed.

/// A tab, as it is written: an arrow and three spaces. The arrow itself is therefore written as its number.
const TAB: &str = "\u{2192}   ";

/// What a text holds that a reader could miss.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Oddities {
    /// Lines that end in a carriage return and a line feed.
    pub crlf: usize,
    /// Lines that end in a line feed alone.
    pub lf: usize,
    /// Characters that were written as their numbers.
    pub hidden: usize,
    /// The lines they are in, from 1, each once.
    pub hidden_lines: Vec<usize>,
    /// Characters outside ASCII that are written as themselves, and so can look like a Latin one.
    pub foreign: usize,
}

impl Oddities {
    fn note(&mut self, letter: char, line: usize) {
        if is_plain(letter) {
            self.foreign += usize::from(!letter.is_ascii());
        } else if letter != '\t' {
            self.hidden += 1;
            if self.hidden_lines.last() != Some(&line) {
                self.hidden_lines.push(line);
            }
        }
    }

    /// Counts what is odd in a one-line text, such as a name.
    pub fn of(text: &str) -> Self {
        let mut found = Self::default();
        text.chars().for_each(|letter| found.note(letter, 1));
        found
    }

    /// Whether there is nothing to say.
    pub const fn is_none(&self) -> bool {
        self.foreign == 0 && self.hidden == 0
    }

    /// How the lines of a text end, in words. The two look the same on a screen and are not the same bytes.
    pub const fn endings(&self) -> &'static str {
        match (self.crlf, self.lf) {
            (0, 0) => "one line",
            (_, 0) => "lines end in CR LF",
            (0, _) => "lines end in LF",
            _ => "some lines end in CR LF and some in LF",
        }
    }
}

/// The blocks whose visible characters every terminal draws one after another, each in a place of its own: Latin, Greek
/// and Cyrillic, common punctuation and signs, and the scripts of East Asia. It is a list of what is allowed, so a
/// script that joins its letters, runs from right to left or is not known here is written in numbers.
const fn is_in_a_known_block(letter: char) -> bool {
    matches!(
        letter,
        '\u{00A1}'..='\u{024F}'
            | '\u{0370}'..='\u{052F}'
            | '\u{1E00}'..='\u{1FFF}'
            | '\u{2010}'..='\u{2027}'
            | '\u{2030}'..='\u{205E}'
            | '\u{20A0}'..='\u{20C0}'
            | '\u{2100}'..='\u{214F}'
            | '\u{2190}'..='\u{22FF}'
            | '\u{3001}'..='\u{30FF}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{AC00}'..='\u{D7A3}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{FF01}'..='\u{FF5E}'
            | '\u{FFE0}'..='\u{FFE6}'
    )
}

/// Whether a character is written as itself.
fn is_plain(letter: char) -> bool {
    if letter.is_ascii() {
        return matches!(letter, ' '..='~');
    }
    // `escape_debug` writes a character as itself only when Unicode calls it printable and it does not join the one
    // before it. That leaves out controls, formats, private and unassigned ones, separators and every other space.
    let printable = letter.escape_debug().eq([letter]);
    printable && !letter.is_whitespace() && is_in_a_known_block(letter) && letter != '\u{2192}'
}

/// One character as it is printed, and the most columns it can take. Whatever is not ASCII counts as two: a terminal
/// that shows it in one leaves a gap at the end of the line, and none ever runs over the edge.
fn printed(letter: char) -> (String, usize) {
    if letter == '\t' {
        (TAB.to_owned(), 5)
    } else if is_plain(letter) {
        (letter.to_string(), if letter.is_ascii() { 1 } else { 2 })
    } else {
        let text = format!("<U+{:04X}>", u32::from(letter));
        let width = text.len();
        (text, width)
    }
}

/// A text on one line, whatever it holds. A line feed is written as its number too.
pub fn one_line(text: &str) -> String {
    text.chars().map(|letter| printed(letter).0).collect()
}

/// Something to print: a text, and what stands before its first line and before each further one. Only the tool
/// writes the two marks, and they are ASCII and equally long.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    first: String,
    next: String,
    text: String,
}

impl Row {
    /// The tool's own words, which are ASCII and short.
    pub fn own(text: impl Into<String>) -> Self {
        Self { first: String::new(), next: String::new(), text: text.into() }
    }

    /// A text after a mark. Its further lines start with as many spaces and a plus sign.
    pub fn after(mark: impl Into<String>, text: impl Into<String>) -> Self {
        let first = mark.into();
        let next = if first.len() < 2 { first.clone() } else { format!("{}+ ", " ".repeat(first.len() - 2)) };
        Self { first, next, text: text.into() }
    }

    /// The lines of this row, none wider than `columns`.
    pub fn lines(&self, columns: usize) -> Vec<String> {
        let mut lines = Vec::new();
        let mut line = self.first.clone();
        let mut width = self.first.len();
        let start = self.next.len();
        for letter in self.text.chars() {
            let (text, wide) = printed(letter);
            if width + wide > columns && width > start {
                lines.push(std::mem::replace(&mut line, self.next.clone()));
                width = start;
            }
            line.push_str(&text);
            width += wide;
        }
        lines.push(line);
        lines
    }
}

/// A whole text with numbered lines, and what is odd in it. A line ends at a line feed, or a carriage return and a
/// line feed, and nowhere else.
pub fn numbered(text: &str) -> (Vec<Row>, Oddities) {
    let mut found = Oddities::default();
    let mut rows = Vec::new();
    let lines: Vec<&str> = text.split('\n').collect();
    let last = lines.len();
    for (index, line) in lines.into_iter().enumerate() {
        let number = index + 1;
        // Only a line that a line feed ended loses its carriage return, and it is counted.
        let line = match line.strip_suffix('\r') {
            Some(shorter) if number < last => {
                found.crlf += 1;
                shorter
            }
            _ => {
                found.lf += usize::from(number < last);
                line
            }
        };
        line.chars().for_each(|letter| found.note(letter, number));
        rows.push(Row::after(format!("{number:>6} | "), line));
    }
    (rows, found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(text: &str) -> String {
        one_line(text)
    }

    #[test]
    fn si_47_what_cannot_be_seen_is_written_as_its_number() {
        for (letter, number) in [
            ('\0', "<U+0000>"),
            ('\u{1b}', "<U+001B>"),
            ('\u{7}', "<U+0007>"),
            ('\u{8}', "<U+0008>"),
            ('\r', "<U+000D>"),
            ('\n', "<U+000A>"),
            ('\u{7f}', "<U+007F>"),
            ('\u{85}', "<U+0085>"),
            ('\u{9b}', "<U+009B>"),
            // Directions, isolates and marks.
            ('\u{202a}', "<U+202A>"),
            ('\u{202e}', "<U+202E>"),
            ('\u{2066}', "<U+2066>"),
            ('\u{2069}', "<U+2069>"),
            ('\u{200e}', "<U+200E>"),
            ('\u{61c}', "<U+061C>"),
            // Zero width, joiners, tags, variation selectors, combining marks.
            ('\u{200b}', "<U+200B>"),
            ('\u{200d}', "<U+200D>"),
            ('\u{2060}', "<U+2060>"),
            ('\u{feff}', "<U+FEFF>"),
            ('\u{ad}', "<U+00AD>"),
            ('\u{e0041}', "<U+E0041>"),
            ('\u{fe0f}', "<U+FE0F>"),
            ('\u{301}', "<U+0301>"),
            // Spaces that are not the space.
            ('\u{a0}', "<U+00A0>"),
            ('\u{2003}', "<U+2003>"),
            ('\u{3000}', "<U+3000>"),
            ('\u{2028}', "<U+2028>"),
            ('\u{2029}', "<U+2029>"),
            // Letters that look like nothing.
            ('\u{3164}', "<U+3164>"),
            ('\u{115f}', "<U+115F>"),
            ('\u{ffa0}', "<U+FFA0>"),
            ('\u{2800}', "<U+2800>"),
            // Marks that join the letter before them, and Hangul vowels that stand alone.
            ('\u{903}', "<U+0903>"),
            ('\u{1161}', "<U+1161>"),
            ('\u{d7b0}', "<U+D7B0>"),
            ('\u{1d159}', "<U+1D159>"),
            ('\u{13441}', "<U+13441>"),
            ('\u{2588}', "<U+2588>"),
            // Right to left, by the letter itself.
            ('\u{5d0}', "<U+05D0>"),
            ('\u{627}', "<U+0627>"),
            ('\u{fb1d}', "<U+FB1D>"),
            ('\u{1e900}', "<U+1E900>"),
            // Private, unassigned, not a character.
            ('\u{e000}', "<U+E000>"),
            ('\u{378}', "<U+0378>"),
            ('\u{ffff}', "<U+FFFF>"),
            // The tool's own arrow.
            ('\u{2192}', "<U+2192>"),
        ] {
            assert_eq!(shown(&letter.to_string()), number);
            assert_eq!(Oddities::of(&letter.to_string()).hidden, 1, "{number}");
        }
        for plain in ["Restart-Service 'Spooler' -Force; $x = \"a\\b\" # ~{}[]", "Ærø Tandklinik GmbH", "日本 Привет €"]
        {
            assert_eq!(shown(plain), plain);
            assert_eq!(Oddities::of(plain).hidden, 0);
        }
        assert_eq!(shown("a\tb"), "a\u{2192}   b");
        assert_eq!(Oddities::of("a\tb").hidden, 0, "a tab is shown and is no surprise");
    }

    #[test]
    fn si_47_no_character_ever_moves_the_cursor_or_escapes_the_count() {
        for number in 0..=0x10_ffff_u32 {
            let Some(letter) = char::from_u32(number) else { continue };
            let (text, width) = printed(letter);
            assert!(!text.chars().any(char::is_control), "{number:04X}");
            assert!(text.chars().count() <= width, "{number:04X}");
            assert!(text.chars().all(|c| c.is_ascii() || is_in_a_known_block(c)), "{number:04X}");
        }
    }

    #[test]
    fn si_47_long_lines_are_broken_by_the_tool_and_marked() {
        let text = "x".repeat(150);
        let row = Row::after("    12 | ", text.as_str());
        for columns in [60, 79, 120] {
            let lines = row.lines(columns);
            assert!(lines.iter().all(|line| line.chars().count() <= columns), "{columns}");
            assert!(lines[0].starts_with("    12 | x"));
            assert!(lines[1..].iter().all(|line| line.starts_with("       + x")), "{lines:?}");
            assert_eq!(lines.iter().map(|line| line.matches('x').count()).sum::<usize>(), 150);
        }
        // A text that imitates the mark still stands behind the real one.
        let fake = format!("{}    13 | harmless", " ".repeat(51));
        assert!(Row::after("    12 | ", fake).lines(60).iter().all(|line| !line.starts_with("    13 |")));
        // Wide characters count twice, so a terminal never breaks the line itself.
        let wide = Row::after("     1 | ", "漢".repeat(40)).lines(60);
        assert!(wide.iter().all(|line| line.matches('漢').count() <= 25), "{wide:?}");
        // A number is never cut in two.
        let hidden = Row::after("     1 | ", "\u{202e}".repeat(20)).lines(60);
        assert_eq!(hidden.iter().map(|line| line.matches("<U+202E>").count()).sum::<usize>(), 20);
    }

    #[test]
    fn si_47_lines_end_only_where_the_script_ends_them() {
        let (rows, found) = numbered("one\r\ntwo\rstill two\u{2028}and\nthree\r");
        let lines: Vec<String> = rows.iter().flat_map(|row| row.lines(100)).collect();
        assert_eq!(lines, ["     1 | one", "     2 | two<U+000D>still two<U+2028>and", "     3 | three<U+000D>",]);
        assert_eq!(found.endings(), "some lines end in CR LF and some in LF");
        assert_eq!((found.hidden, found.hidden_lines, found.foreign), (3, vec![2, 3], 0));
        assert_eq!(numbered("a\nb").1.endings(), "lines end in LF");
        assert_eq!(numbered("a\r\nb").1.endings(), "lines end in CR LF");
        assert_eq!(numbered("").0.len(), 1);
        // What cannot be seen does not hide that another letter can: a control character is ASCII too.
        let (_, found) = numbered("# \u{c}\nGet-Servi\u{441}e\n");
        assert_eq!((found.hidden, found.foreign), (1, 1));
        assert!(
            Oddities::of("a\tb").is_none() && !Oddities::of("\u{c}").is_none() && !Oddities::of("\u{441}").is_none()
        );
    }
}
