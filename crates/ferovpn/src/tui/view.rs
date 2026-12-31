//! Drawing. Everything is legible at 80×24.

use ferovpn_core::check::{Field, Finding, Level, PeerField};
use ferovpn_core::import::Import;
use ferovpn_core::profile::{ConnState, ProfileEntry};
use ferovpn_core::review::{Difference, differences, yes_no};
use ferovpn_core::t;
use ferovpn_core::text::clean;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Row, Table, TableState};

use super::app::{App, Popup, Prompt, Review, Screen};
use super::form::{self, Choice, Form};
use super::input::Input;
use super::theme::Theme;
use crate::output;

const LABEL_WIDTH: usize = 14;
const FORM_LABEL_WIDTH: u16 = 24;

pub fn draw(app: &App, frame: &mut Frame<'_>) {
    let title = match &app.screen {
        Screen::Main => t!("title-main"),
        Screen::Editor(form) if form.original.is_some() => t!("title-edit"),
        Screen::Editor(form) if form.is_wireguard() => t!("title-new-wireguard"),
        Screen::Editor(_) => t!("title-new-openvpn"),
        Screen::ImportPath { .. } | Screen::Import { .. } => t!("title-import"),
        Screen::Review(_) => t!("title-review"),
        Screen::Export { .. } => t!("title-export"),
    };
    let block = Block::bordered()
        .border_set(app.theme.border())
        .title(Span::styled(format!(" {title} "), app.theme.title()))
        .title_top(Line::from(" NetworkManager ").right_aligned());
    let inner = block.inner(frame.area());
    frame.render_widget(block, frame.area());

    let [body, line, bottom] =
        Layout::vertical([Constraint::Min(1), Constraint::Length(1), Constraint::Length(1)])
            .areas(inner);
    let rule = app.theme.line().repeat(line.width.into());
    frame.render_widget(Paragraph::new(rule), line);
    let hints = draw_screen(app, frame, body);
    let bottom_text = if app.busy {
        Line::styled(t!("busy"), app.theme.warning())
    } else if let Some(notice) = &app.notice {
        Line::styled(notice.as_str(), app.theme.good())
    } else {
        Line::raw(hints)
    };
    frame.render_widget(Paragraph::new(bottom_text), padded(bottom));

    if let Some(popup) = &app.popup {
        draw_popup(app.theme, popup, frame);
    }
    if let Some(prompt) = app.prompts.front() {
        draw_prompt(app.theme, prompt, frame);
    }
}

/// Returns the keys that work here.
fn draw_screen(app: &App, frame: &mut Frame<'_>, body: Rect) -> String {
    match &app.screen {
        Screen::Main => draw_main(app, frame, body),
        Screen::Editor(form) => {
            draw_editor(app, form, frame, padded(body));
            if form.is_wireguard() { t!("keys-editor-wireguard") } else { t!("keys-editor") }
        }
        Screen::ImportPath { path, files, error } => {
            let lines = files.iter().map(|file| Line::raw(clean(file))).collect();
            draw_path(app.theme, frame, padded(body), path, error.as_deref(), lines);
            t!("keys-import-path")
        }
        Screen::Import { import, scroll } => {
            draw_import(app, import, *scroll, frame, padded(body));
            t!("keys-import")
        }
        Screen::Review(review) => {
            draw_review(app.theme, review, frame, padded(body));
            t!("keys-review")
        }
        Screen::Export { path, with_secrets, error, .. } => {
            let choice = t!("export-secrets", answer = yes_no(*with_secrets));
            let mut lines = vec![Line::raw(choice)];
            if *with_secrets {
                lines.push(Line::styled(t!("export-secrets-warning"), app.theme.warning()));
            }
            draw_path(app.theme, frame, padded(body), path, error.as_deref(), lines);
            t!("keys-export")
        }
    }
}

// --- main screen ---

fn draw_main(app: &App, frame: &mut Frame<'_>, body: Rect) -> String {
    let list_width = (body.width * 2 / 5).clamp(24, 50);
    let [list, line, details] = Layout::horizontal([
        Constraint::Length(list_width),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .areas(body);
    let bar = app.theme.border().vertical_left;
    frame.render_widget(Paragraph::new(vec![Line::raw(bar); line.height.into()]), line);

    draw_list(app, frame, list);
    let lines = match (&app.offline, app.current()) {
        (Some(reason), _) => wrapped("", reason, details.width.into(), app.theme.error()).collect(),
        (None, Some(entry)) => detail_lines(app, entry, details.width.saturating_sub(2).into()),
        (None, None) if app.entries.is_empty() => vec![Line::raw(t!("no-profiles"))],
        (None, None) => vec![Line::raw(t!("no-matches"))],
    };
    draw_lines(app.theme, frame, padded(details), lines);
    if app.filtering { t!("keys-filter") } else { t!("keys-main") }
}

fn draw_list(app: &App, frame: &mut Frame<'_>, area: Rect) {
    let [head, area] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(padded(area));
    if app.filtering || !app.filter.is_empty() {
        let label = t!("filter-label");
        let start = Line::raw(label.as_str()).width() as u16 + 1;
        frame.render_widget(Paragraph::new(label), head);
        let field = Rect { x: head.x + start, width: head.width.saturating_sub(start), ..head };
        draw_input(frame, field, &app.filter, app.filtering, false);
    } else {
        frame.render_widget(Paragraph::new(t!("profiles")).style(app.theme.title()), head);
    }

    let shown = app.shown();
    let rows = shown.iter().map(|entry| {
        let state = if app.switching.contains(&entry.id) {
            ConnState::Connecting
        } else {
            app.status(&entry.id).state
        };
        let failed = entry.problem.is_some() || app.failures.contains_key(&entry.id);
        let symbol = match state {
            ConnState::Down if failed => Span::styled("!", app.theme.error()),
            ConnState::Up => Span::styled(app.theme.state(state), app.theme.good()),
            _ => Span::raw(app.theme.state(state)),
        };
        let kind = Span::raw(clean(&entry.kind().to_string()));
        Row::new([symbol, Span::raw(clean(&entry.name)), kind])
    });
    let widths = [Constraint::Length(1), Constraint::Min(8), Constraint::Length(11)];
    let table = Table::new(rows, widths).row_highlight_style(app.theme.selected());
    let mut state = TableState::new().with_selected((!shown.is_empty()).then_some(app.selected));
    frame.render_stateful_widget(table, area, &mut state);
}

fn detail_lines(app: &App, entry: &ProfileEntry, width: usize) -> Vec<Line<'static>> {
    let theme = app.theme;
    let mut lines = vec![Line::styled(clean(&entry.name), theme.title()), Line::default()];
    let rows = output::details(entry, &app.status(&entry.id));
    let (first, rest) = rows.split_at(rows.len().min(2));
    let row = |(name, value): &(String, String)| {
        wrapped(name, value, width, Style::new()).collect::<Vec<_>>()
    };
    lines.extend(first.iter().flat_map(row));
    // Before the rest, which may not all fit.
    if let Some(failure) = app.failures.get(&entry.id) {
        lines.extend(wrapped(&t!("label-last-error"), failure, width, theme.error()));
    }
    for finding in app.findings(entry) {
        lines.extend(finding_lines(theme, &finding, width));
    }
    lines.extend(rest.iter().flat_map(row));
    lines
}

// --- editor ---

fn draw_editor(app: &App, form: &Form, frame: &mut Frame<'_>, area: Rect) {
    let theme = app.theme;
    let [area, message] = Layout::vertical([Constraint::Min(1), Constraint::Length(2)]).areas(area);
    let findings = form.read(app.around()).findings;
    let due: Vec<_> = findings.iter().filter(|finding| form.is_due(finding)).collect();
    let on_row = |row: form::Row| {
        let field = move |f: &&&Finding| matches!(row, form::Row::Text(x) | form::Row::Choice(x) if f.field == Some(x));
        due.iter().find(field).copied()
    };

    // Each entry is one line of the screen. Only rows can have the focus.
    enum Item {
        Row(form::Row),
        Text(Line<'static>),
    }
    let mut items = Vec::new();
    let mut last_peer = None;
    for row in form.rows() {
        if let form::Row::Text(Field::Peer(index, _)) = row
            && last_peer.replace(index) != Some(index)
        {
            items.push(Item::Text(Line::default()));
            items.push(Item::Text(Line::styled(
                t!("peer-number", number = index + 1),
                theme.title(),
            )));
        }
        items.push(Item::Row(row));
        if form.is_wireguard() && row == form::Row::Text(Field::PrivateKey) {
            let key = form.own_public_key().map(|key| key.to_string());
            let label = format!("  {}", t!("field-own-public-key"));
            let label = format!("{label:0$}", usize::from(FORM_LABEL_WIDTH));
            let key = key.unwrap_or_else(|| t!("not-known"));
            items.push(Item::Text(Line::from(vec![
                Span::styled(label, theme.label()),
                Span::raw(key),
            ])));
        }
    }
    let focus = items.iter().position(|item| matches!(item, Item::Row(row) if *row == form.focus));
    // One line further than needed, to show that there is more.
    let skip = (focus.unwrap_or(0) + 2).saturating_sub(area.height.into());
    for (item, line) in items.into_iter().skip(skip).zip(area.rows()) {
        match item {
            Item::Text(text) => frame.render_widget(text, line),
            Item::Row(row) => draw_row(theme, form, row, on_row(row), frame, line),
        }
    }

    let general = || due.iter().find(|f| f.level == Level::Error).or(due.first()).copied();
    if let Some(finding) = on_row(form.focus).or_else(general) {
        let lines: Vec<_> = finding_lines(theme, finding, message.width.into()).collect();
        frame.render_widget(Paragraph::new(lines), message);
    }
}

fn draw_row(
    theme: Theme,
    form: &Form,
    row: form::Row,
    finding: Option<&Finding>,
    frame: &mut Frame<'_>,
    line: Rect,
) {
    let [label_area, value_area, mark_area] = Layout::horizontal([
        Constraint::Length(FORM_LABEL_WIDTH),
        Constraint::Min(1),
        Constraint::Length(2),
    ])
    .areas(line);
    let focused = form.focus == row;
    let label = match row {
        form::Row::Text(field) | form::Row::Choice(field) => field.label(),
        form::Row::Autoconnect => t!("field-autoconnect"),
        form::Row::Routes => t!("field-routes"),
    };
    let marker = if focused { "> " } else { "  " };
    let style = if focused { theme.title() } else { theme.label() };
    frame.render_widget(Line::styled(format!("{marker}{label}"), style), label_area);
    if let Some(finding) = finding {
        frame.render_widget(Line::styled(" !", level_style(theme, finding.level)), mark_area);
    }

    let form::Row::Text(field) = row else {
        let hint = if focused { t!("space-changes") } else { String::new() };
        let text = match form.choice(row) {
            Some(Choice::On(on)) => format!("[{}] {hint}", if on { "x" } else { " " }),
            Some(Choice::Word(word)) if focused => format!("{word}  ({hint})"),
            Some(Choice::Word(word)) => word,
            None => String::new(),
        };
        return frame.render_widget(Line::raw(text), value_area);
    };
    let Some(input) = form.input(field) else { return };
    let kept = form.kept(field);
    let masked = kept.as_ref().is_some_and(|kept| kept.masked);
    if input.is_empty() {
        let placeholder = kept.map_or_else(|| example(field), |kept| clean(&kept.text));
        frame.render_widget(Line::styled(placeholder, theme.dim()), value_area);
    }
    draw_input(frame, value_area, input, focused, masked);
}

fn example(field: Field) -> String {
    match field {
        Field::Addresses => t!("example-addresses"),
        Field::Dns => t!("example-dns"),
        Field::Peer(_, PeerField::PublicKey) => t!("example-public-key"),
        Field::Peer(_, PeerField::Endpoint) => t!("example-endpoint"),
        Field::Peer(_, PeerField::AllowedIps) => t!("example-allowed-ips"),
        Field::Gateways => t!("example-gateways"),
        Field::Port => t!("example-port"),
        Field::User => t!("example-user"),
        Field::Ca | Field::Certificate | Field::Key | Field::StaticKey | Field::TlsKey => {
            t!("example-file")
        }
        Field::DataCiphers => t!("example-ciphers"),
        Field::ServerName => t!("example-server-name"),
        Field::Name | Field::Interface | Field::PrivateKey => String::new(),
        _ => t!("example-optional"),
    }
}

// --- other screens ---

fn draw_path(
    theme: Theme,
    frame: &mut Frame<'_>,
    area: Rect,
    path: &Input,
    error: Option<&str>,
    below: Vec<Line<'static>>,
) {
    let label = t!("file-label");
    let start = Line::raw(label.as_str()).width() as u16 + 1;
    let [first, _, rest] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1), Constraint::Min(1)])
            .areas(area);
    frame.render_widget(Line::styled(label, theme.label()), first);
    let field = Rect { x: first.x + start, width: first.width.saturating_sub(start), ..first };
    draw_input(frame, field, path, true, false);
    let mut lines = Vec::new();
    if let Some(error) = error {
        lines.extend(wrapped("", error, rest.width.into(), theme.error()));
        lines.push(Line::default());
    }
    lines.extend(below);
    draw_lines(theme, frame, rest, lines);
}

fn draw_import(app: &App, import: &Import, scroll: u16, frame: &mut Frame<'_>, area: Rect) {
    let width = area.width.into();
    let mut lines = Vec::new();
    // What needs attention comes first.
    if !import.dropped.is_empty() {
        lines.push(Line::styled(t!("dropped-title"), app.theme.warning()));
        for dropped in &import.dropped {
            let number = t!("line-number", number = dropped.line);
            lines.extend(wrapped(&format!("  {number}"), &dropped.setting, width, Style::new()));
        }
        lines.push(Line::default());
    }
    let findings = import.all_findings(app.around());
    for finding in &findings {
        lines.extend(finding_lines(app.theme, finding, width));
    }
    if !findings.is_empty() {
        lines.push(Line::default());
    }
    lines.extend(difference_lines(app.theme, &differences(None, &import.draft), width));
    draw_scrolled(app.theme, frame, area, lines, scroll);
}

fn draw_review(theme: Theme, review: &Review, frame: &mut Frame<'_>, area: Rect) {
    let width = area.width.into();
    let mut lines = Vec::new();
    for finding in &review.findings {
        lines.extend(finding_lines(theme, finding, width));
    }
    if !review.findings.is_empty() {
        lines.push(Line::default());
    }
    lines.extend(difference_lines(theme, &review.differences, width));
    draw_scrolled(theme, frame, area, lines, review.scroll);
}

fn difference_lines(
    theme: Theme,
    differences: &[Difference],
    width: usize,
) -> impl Iterator<Item = Line<'static>> {
    differences.iter().flat_map(move |difference| {
        let missing = || t!("not-set");
        let value = match (&difference.old, &difference.new) {
            (None, Some(new)) => new.clone(),
            (old, new) => {
                let old = old.clone().unwrap_or_else(missing);
                format!("{old} {} {}", theme.arrow(), new.clone().unwrap_or_else(missing))
            }
        };
        wrapped_at(26, &difference.setting, &value, width, Style::new())
    })
}

fn draw_popup(theme: Theme, popup: &Popup, frame: &mut Frame<'_>) {
    let (title, text, keys) = match popup {
        Popup::Help => (t!("title-help"), help(), t!("keys-any")),
        Popup::NewType => {
            let types = vec![t!("new-wireguard"), t!("new-openvpn")];
            (t!("title-new-type"), types, t!("keys-new-type"))
        }
        Popup::Message(text) => (t!("title-message"), vec![text.clone()], t!("keys-any")),
        Popup::Confirm { question, .. } => {
            (t!("title-question"), vec![question.clone()], t!("keys-yes-no"))
        }
        Popup::Discard => (t!("title-question"), vec![t!("discard-question")], t!("keys-yes-no")),
    };
    let screen = frame.area();
    let width = screen.width.saturating_sub(8).min(64);
    let mut lines: Vec<_> = text
        .iter()
        .flat_map(|text| wrapped("", text, usize::from(width).saturating_sub(4), Style::new()))
        .collect();
    lines.push(Line::default());
    lines.push(Line::styled(keys, theme.dim()));
    let inner = draw_box(theme, frame, &title, width, lines.len() as u16);
    frame.render_widget(Paragraph::new(lines), inner);
}

/// Draws an empty box in the middle, and returns the space in it.
fn draw_box(theme: Theme, frame: &mut Frame<'_>, title: &str, width: u16, lines: u16) -> Rect {
    let screen = frame.area();
    let height = (lines + 2).min(screen.height);
    let area =
        Rect { x: (screen.width - width) / 2, y: (screen.height - height) / 2, width, height };
    let block = Block::bordered()
        .border_set(theme.border())
        .title(Span::styled(format!(" {title} "), theme.title()));
    let inner = block.inner(area);
    frame.render_widget(Clear, area);
    frame.render_widget(block, area);
    padded(inner)
}

fn draw_prompt(theme: Theme, prompt: &Prompt, frame: &mut Frame<'_>) {
    let width = frame.area().width.saturating_sub(8).min(64);
    let column = usize::from(width).saturating_sub(4);
    let request = &prompt.request;
    let mut above = Vec::new();
    if let Some(message) = &request.message {
        above.extend(wrapped("", &clean(message), column, Style::new()));
        above.push(Line::default());
    }
    let mut below = vec![Line::default()];
    if let Some(note) = &request.note {
        below.extend(wrapped("", note, column, theme.warning()));
        below.push(Line::default());
    }
    below.push(Line::styled(t!("keys-prompt"), theme.dim()));

    // The label can be a long question from the server.
    let labels: Vec<Vec<_>> = request
        .fields
        .iter()
        .map(|field| wrapped("", &field.label, column, theme.label()).collect())
        .collect();
    let fields: usize = labels.iter().map(|label| label.len() + 1).sum();
    // The answers must fit, whatever the server says.
    let space = usize::from(frame.area().height).saturating_sub(2 + fields + below.len());
    above.truncate(space);

    let title = t!("login-to", name = clean(&request.profile));
    let height = above.len() + fields + below.len();
    let area = draw_box(theme, frame, &title, width, height as u16);
    let mut lines = area.rows();
    let mut draw = |frame: &mut Frame<'_>, text: Line<'static>| {
        if let Some(line) = lines.next() {
            frame.render_widget(text, line);
        }
    };
    above.into_iter().for_each(|line| draw(frame, line));
    let mut inputs = Vec::new();
    let mut at = area.y + (height - fields - below.len()) as u16;
    for (index, label) in labels.into_iter().enumerate() {
        at += label.len() as u16;
        label.into_iter().for_each(|line| draw(frame, line));
        let marker = if index == prompt.focus { "> " } else { "  " };
        draw(frame, Line::raw(marker));
        inputs.push(at);
        at += 1;
    }
    below.into_iter().for_each(|line| draw(frame, line));
    for (index, y) in inputs.into_iter().enumerate().filter(|(_, y)| *y < area.bottom()) {
        let field = Rect { x: area.x + 2, y, width: area.width.saturating_sub(2), height: 1 };
        let masked = !request.fields[index].echo;
        draw_input(frame, field, &prompt.inputs[index], index == prompt.focus, masked);
    }
}

fn help() -> Vec<String> {
    vec![
        t!("help-move"),
        t!("help-enter"),
        t!("help-new"),
        t!("help-edit"),
        t!("help-delete"),
        t!("help-import"),
        t!("help-export"),
        t!("help-filter"),
        t!("help-quit"),
        String::new(),
        t!("help-symbols"),
    ]
}

// --- pieces ---

fn draw_input(frame: &mut Frame<'_>, area: Rect, input: &Input, focused: bool, masked: bool) {
    let (text, column) = input.visible(area.width, masked);
    if !text.is_empty() {
        frame.render_widget(Line::raw(text), area);
    }
    if focused {
        frame.set_cursor_position(Position { x: area.x + column, y: area.y });
    }
}

fn draw_scrolled(
    theme: Theme,
    frame: &mut Frame<'_>,
    area: Rect,
    mut lines: Vec<Line<'_>>,
    scroll: u16,
) {
    let furthest = lines.len().saturating_sub(area.height.into());
    let lines = lines.split_off(furthest.min(scroll.into()));
    draw_lines(theme, frame, area, lines);
}

/// Draws lines from the top, and says so if they do not all fit.
fn draw_lines(theme: Theme, frame: &mut Frame<'_>, area: Rect, mut lines: Vec<Line<'_>>) {
    let height = usize::from(area.height);
    if lines.len() > height && height > 0 {
        lines.truncate(height - 1);
        lines.push(Line::styled(t!("more"), theme.dim()));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn finding_lines(
    theme: Theme,
    finding: &Finding,
    width: usize,
) -> impl Iterator<Item = Line<'static>> {
    wrapped("", &output::finding(finding), width, level_style(theme, finding.level))
}

fn level_style(theme: Theme, level: Level) -> Style {
    match level {
        Level::Error => theme.error(),
        Level::Warning => theme.warning(),
    }
}

fn wrapped(
    label: &str,
    value: &str,
    width: usize,
    style: Style,
) -> impl Iterator<Item = Line<'static>> + use<> {
    // Two columns, unless the label needs more.
    let column = if label.is_empty() { 0 } else { LABEL_WIDTH.max(Line::raw(label).width() + 1) };
    wrapped_at(column, label, value, width, style)
}

/// A label and a value in two columns, with the value continuing below itself.
fn wrapped_at(
    column: usize,
    label: &str,
    value: &str,
    width: usize,
    style: Style,
) -> impl Iterator<Item = Line<'static>> + use<> {
    let space = width.saturating_sub(column).max(8);
    let mut rows = vec![String::new()];
    let columns = |text: &str| Line::raw(text).width();
    for word in value.split(' ') {
        let row = rows.last_mut().expect("there is always a row");
        if !row.is_empty() && columns(row) + 1 + columns(word) <= space {
            row.push(' ');
            row.push_str(word);
            continue;
        }
        if !row.is_empty() {
            rows.push(String::new());
        }
        // A word such as a key can be longer than the column.
        for c in word.chars() {
            let row = rows.last_mut().expect("there is always a row");
            if columns(row) + columns(c.encode_utf8(&mut [0; 4])) > space {
                rows.push(c.to_string());
            } else {
                row.push(c);
            }
        }
    }
    let label = format!("{label:column$}");
    rows.into_iter().enumerate().map(move |(index, row)| {
        let label = if index == 0 { label.clone() } else { " ".repeat(column) };
        Line::from(vec![Span::raw(label), Span::styled(row, style)])
    })
}

fn padded(area: Rect) -> Rect {
    Rect { x: area.x + 1, width: area.width.saturating_sub(2), ..area }
}
