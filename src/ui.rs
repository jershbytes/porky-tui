use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};

use crate::app::{App, FormMode, Screen, Status};
use crate::record::{TextField, relative_name};

pub fn draw(frame: &mut Frame, app: &mut App) {
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .split(frame.area());

    render_header(frame, app, chunks[0]);
    match app.screen {
        Screen::Domains => render_domains(frame, app, chunks[1]),
        Screen::Records | Screen::Form | Screen::ConfirmDelete | Screen::Detail => {
            render_records(frame, app, chunks[1]);
        }
        Screen::Dnssec | Screen::DnssecForm | Screen::DnssecConfirmDelete => {
            render_dnssec(frame, app, chunks[1]);
        }
    }
    render_status(frame, app, chunks[2]);
    render_footer(frame, app, chunks[3]);

    if app.screen == Screen::Form {
        render_form(frame, app);
    }
    if app.screen == Screen::ConfirmDelete {
        render_confirm(frame, app);
    }
    if app.screen == Screen::Detail {
        render_detail(frame, app);
    }
    if app.screen == Screen::DnssecForm {
        render_dnssec_form(frame, app);
    }
    if app.screen == Screen::DnssecConfirmDelete {
        render_dnssec_confirm(frame, app);
    }
    if app.help {
        render_help(frame);
    }
}

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let context = match app.screen {
        Screen::Domains => "Domains".to_string(),
        Screen::Dnssec | Screen::DnssecForm | Screen::DnssecConfirmDelete => format!(
            "{} · DNSSEC",
            app.selected_domain.clone().unwrap_or_default()
        ),
        _ => app
            .selected_domain
            .clone()
            .unwrap_or_else(|| "Records".to_string()),
    };
    let line = Line::from(vec![
        Span::styled(
            " porkbun-tui ",
            Style::new()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(context, Style::new().fg(Color::Gray)),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn render_domains(frame: &mut Frame, app: &App, area: Rect) {
    let title = if app.filter_mode {
        format!(
            " Domains ({})  filter: {}█ ",
            app.filtered_domains.len(),
            app.domain_filter
        )
    } else if app.domain_filter.is_empty() {
        format!(" Domains ({}) ", app.filtered_domains.len())
    } else {
        format!(
            " Domains ({}/{})  filter: {} ",
            app.filtered_domains.len(),
            app.domains.len(),
            app.domain_filter
        )
    };
    let block = Block::bordered()
        .title(title)
        .border_style(Style::new().fg(Color::DarkGray));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let header = Row::new(vec!["Domain", "Status", "Expires", "API"])
        .style(Style::new().fg(Color::Gray).add_modifier(Modifier::BOLD));
    let rows = app.filtered_domains.iter().map(|&index| {
        let domain = &app.domains[index];
        let api = match domain.api_access {
            Some(1) => Cell::from("yes").style(Style::new().fg(Color::Green)),
            Some(0) => Cell::from("no").style(Style::new().fg(Color::Red)),
            _ => Cell::from("—").style(Style::new().fg(Color::DarkGray)),
        };
        let status = domain.status.clone().unwrap_or_default();
        let status_style = if status.eq_ignore_ascii_case("ACTIVE") {
            Style::new().fg(Color::Green)
        } else {
            Style::new().fg(Color::Gray)
        };
        let expires = domain
            .expire_date
            .as_deref()
            .and_then(|date| date.split_whitespace().next())
            .unwrap_or("");
        Row::new(vec![
            Cell::from(domain.name().to_string()),
            Cell::from(status).style(status_style),
            Cell::from(expires.to_string()).style(Style::new().fg(Color::Gray)),
            api,
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Percentage(42),
            Constraint::Percentage(14),
            Constraint::Percentage(24),
            Constraint::Percentage(10),
        ],
    )
    .header(header)
    .row_highlight_style(
        Style::new()
            .bg(Color::DarkGray)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");
    let mut state = TableState::default();
    if !app.filtered_domains.is_empty() {
        state.select(Some(app.domain_cursor));
    }
    frame.render_stateful_widget(table, inner, &mut state);

    if app.filtered_domains.is_empty()
        && app.pending.is_none()
        && !matches!(app.status, Status::Error(_))
    {
        let message = if app.domains.is_empty() {
            "No domains found. Check your API key and API access settings."
        } else {
            "No domains match the filter."
        };
        frame.render_widget(
            Paragraph::new(message)
                .alignment(Alignment::Center)
                .style(Style::new().fg(Color::Gray)),
            empty_area(inner),
        );
    }
}

fn render_records(frame: &mut Frame, app: &App, area: Rect) {
    let domain = app.selected_domain.as_deref().unwrap_or("");
    let title = format!(" {domain} — {} records ", app.records.len());
    let block = Block::bordered()
        .title(title)
        .border_style(Style::new().fg(Color::DarkGray));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let header = Row::new(vec!["Type", "Host", "Answer", "TTL", "Prio", "Notes"])
        .style(Style::new().fg(Color::Gray).add_modifier(Modifier::BOLD));
    let rows = app.records.iter().map(|record| {
        Row::new(vec![
            Cell::from(record.record_type.clone()).style(Style::new().fg(Color::Cyan)),
            Cell::from(relative_name(&record.name, domain)),
            Cell::from(record.content.clone()),
            Cell::from(record.ttl.clone()).style(Style::new().fg(Color::Gray)),
            Cell::from(record.prio.clone().unwrap_or_default()).style(Style::new().fg(Color::Gray)),
            Cell::from(record.notes.clone().unwrap_or_default())
                .style(Style::new().fg(Color::DarkGray)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Percentage(20),
            Constraint::Percentage(38),
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Percentage(20),
        ],
    )
    .header(header)
    .row_highlight_style(
        Style::new()
            .bg(Color::DarkGray)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");
    let mut state = TableState::default();
    if !app.records.is_empty() {
        state.select(Some(app.record_cursor));
    }
    frame.render_stateful_widget(table, inner, &mut state);

    if app.records.is_empty() && app.pending.is_none() && !matches!(app.status, Status::Error(_)) {
        frame.render_widget(
            Paragraph::new("No records yet. Press `a` to add one.")
                .alignment(Alignment::Center)
                .style(Style::new().fg(Color::Gray)),
            empty_area(inner),
        );
    }
}

fn render_dnssec(frame: &mut Frame, app: &App, area: Rect) {
    let domain = app.selected_domain.as_deref().unwrap_or("");
    let count = app.dnssec_records.len();
    let title = format!(
        " DNSSEC — {domain} ({count} record{}) ",
        if count == 1 { "" } else { "s" }
    );
    let block = Block::bordered()
        .title(title)
        .border_style(Style::new().fg(Color::DarkGray));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let header = Row::new(vec![
        "Key Tag",
        "Algorithm",
        "Digest Type",
        "Digest",
        "Key Data",
    ])
    .style(Style::new().fg(Color::Gray).add_modifier(Modifier::BOLD));
    let rows = app.dnssec_records.iter().map(|entry| {
        Row::new(vec![
            Cell::from(entry.key_tag.clone()).style(Style::new().fg(Color::Cyan)),
            Cell::from(entry.alg.clone()),
            Cell::from(entry.digest_type.clone()),
            Cell::from(entry.digest.clone()).style(Style::new().fg(Color::Gray)),
            Cell::from(if entry.pub_key.is_some() {
                "yes"
            } else {
                "—"
            })
            .style(Style::new().fg(Color::DarkGray)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(9),
            Constraint::Length(10),
            Constraint::Length(12),
            Constraint::Percentage(50),
            Constraint::Length(9),
        ],
    )
    .header(header)
    .row_highlight_style(
        Style::new()
            .bg(Color::DarkGray)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");
    let mut state = TableState::default();
    if !app.dnssec_records.is_empty() {
        state.select(Some(app.dnssec_cursor));
    }
    frame.render_stateful_widget(table, inner, &mut state);

    if app.dnssec_records.is_empty()
        && app.pending.is_none()
        && !matches!(app.status, Status::Error(_))
    {
        frame.render_widget(
            Paragraph::new("No DNSSEC records. Press `a` to add one.")
                .alignment(Alignment::Center)
                .style(Style::new().fg(Color::Gray)),
            empty_area(inner),
        );
    }
}

fn render_dnssec_form(frame: &mut Frame, app: &App) {
    let area = centered_rect(62, 58, frame.area());
    frame.render_widget(Clear, area);

    let title = format!(
        " Add DNSSEC record — {} ",
        app.selected_domain.as_deref().unwrap_or("")
    );
    let block = Block::bordered()
        .title(title)
        .border_style(Style::new().fg(Color::Cyan));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let labels = ["Key Tag", "Algorithm", "Digest Type", "Digest"];
    let mut constraints = Vec::new();
    for _ in labels {
        constraints.push(Constraint::Length(1));
        constraints.push(Constraint::Length(1));
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(1));
    constraints.push(Constraint::Length(1));
    let rows = Layout::vertical(constraints).split(inner);

    let mut cursor: Option<Position> = None;
    for (index, label) in labels.iter().enumerate() {
        let label_area = rows[index * 3];
        let input_area = rows[index * 3 + 1];
        let focused = app.dnssec_form.focus == index;
        let label_style = if focused {
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(Color::Gray)
        };
        frame.render_widget(Paragraph::new(*label).style(label_style), label_area);
        if let Some(field) = app.dnssec_form.field(index)
            && let Some(position) = render_text_input(frame, input_area, field, focused)
        {
            cursor = Some(position);
        }
    }

    let message_area = rows[labels.len() * 3];
    let message = app.dnssec_form.error.clone().unwrap_or_else(|| {
        "Use algorithm 8 (RSA/SHA-256) or 13 (ECDSA/SHA-256); digest type 2 (SHA-256) is widely accepted."
            .to_string()
    });
    let message_style = if app.dnssec_form.error.is_some() {
        Style::new().fg(Color::Red)
    } else {
        Style::new().fg(Color::DarkGray)
    };
    frame.render_widget(
        Paragraph::new(message)
            .style(message_style)
            .wrap(Wrap { trim: true }),
        message_area,
    );
    frame.render_widget(
        Paragraph::new("Tab/↑↓ move · Enter save · Esc cancel")
            .style(Style::new().fg(Color::DarkGray)),
        rows[labels.len() * 3 + 1],
    );

    if let Some(position) = cursor {
        frame.set_cursor_position(position);
    }
}

fn render_dnssec_confirm(frame: &mut Frame, app: &App) {
    let area = centered_rect(60, 36, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Delete DNSSEC record ")
        .border_style(Style::new().fg(Color::Red));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(entry) = app
        .dnssec_confirm
        .and_then(|index| app.dnssec_records.get(index))
    else {
        return;
    };
    let text = vec![
        Line::from(vec![
            Span::styled("Key tag ", Style::new().fg(Color::Gray)),
            Span::styled(
                entry.key_tag.clone(),
                Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Algorithm ", Style::new().fg(Color::Gray)),
            Span::styled(entry.alg.clone(), Style::new().fg(Color::White)),
            Span::raw("   "),
            Span::styled("Digest type ", Style::new().fg(Color::Gray)),
            Span::styled(entry.digest_type.clone(), Style::new().fg(Color::White)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            entry.digest.clone(),
            Style::new().fg(Color::Gray),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "The registry may delete all records matching this key data.",
            Style::new().fg(Color::Red),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "y delete · n cancel",
            Style::new().fg(Color::DarkGray),
        )),
    ];
    frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), inner);
}

fn render_text_input(
    frame: &mut Frame,
    area: Rect,
    field: &TextField,
    focused: bool,
) -> Option<Position> {
    let style = if focused {
        Style::new().bg(Color::DarkGray).fg(Color::White)
    } else {
        Style::new().fg(Color::White)
    };
    let width = area.width.saturating_sub(2) as usize;
    let scroll = field.cursor.saturating_sub(width.saturating_sub(1));
    let display: String = field.value.chars().skip(scroll).take(width).collect();
    frame.render_widget(Paragraph::new(format!(" {display} ")).style(style), area);
    if focused {
        let x = area.x + 1 + (field.cursor - scroll) as u16;
        let x = x.min(area.right().saturating_sub(1));
        Some(Position::new(x, area.y))
    } else {
        None
    }
}

fn render_form(frame: &mut Frame, app: &App) {
    let area = centered_rect(72, 82, frame.area());
    frame.render_widget(Clear, area);

    let title = match &app.form_mode {
        FormMode::Add => format!(
            " Add record — {} ",
            app.selected_domain.as_deref().unwrap_or("")
        ),
        FormMode::Edit { .. } => format!(
            " Edit record — {} ",
            app.selected_domain.as_deref().unwrap_or("")
        ),
    };
    let block = Block::bordered()
        .title(title)
        .border_style(Style::new().fg(Color::Cyan));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let visible = app.form.visible_fields();
    let mut constraints = Vec::new();
    for _ in &visible {
        constraints.push(Constraint::Length(1));
        constraints.push(Constraint::Length(1));
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(1));
    constraints.push(Constraint::Length(1));
    let rows = Layout::vertical(constraints).split(inner);

    let mut cursor: Option<Position> = None;

    for (slot, &field_index) in visible.iter().enumerate() {
        let label_area = rows[slot * 3];
        let input_area = rows[slot * 3 + 1];
        let focused = app.form.focus == field_index;

        let (label, value, is_type) = match field_index {
            0 => (
                "Type",
                format!(
                    "◀ {} — {} ▶",
                    app.form.record_type.as_str(),
                    app.form.record_type.description()
                ),
                true,
            ),
            1 => ("Host", app.form.host.value.clone(), false),
            2 => ("Answer", app.form.content.value.clone(), false),
            3 => ("TTL (seconds)", app.form.ttl.value.clone(), false),
            4 => ("Priority", app.form.prio.value.clone(), false),
            5 => ("Notes", app.form.notes.value.clone(), false),
            _ => ("", String::new(), false),
        };

        let label_style = if focused {
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(Color::Gray)
        };
        frame.render_widget(Paragraph::new(label).style(label_style), label_area);

        let input_style = if focused {
            Style::new().bg(Color::DarkGray).fg(Color::White)
        } else {
            Style::new().fg(Color::White)
        };

        if is_type {
            frame.render_widget(
                Paragraph::new(format!(" {value} ")).style(input_style),
                input_area,
            );
        } else if let Some(field) = app.form.field(field_index)
            && let Some(position) = render_text_input(frame, input_area, field, focused)
        {
            cursor = Some(position);
        }
    }

    let message_area = rows[visible.len() * 3];
    let message = app
        .form
        .error
        .clone()
        .unwrap_or_else(|| format!("Answer format: {}", app.form.record_type.content_hint()));
    let message_style = if app.form.error.is_some() {
        Style::new().fg(Color::Red)
    } else {
        Style::new().fg(Color::DarkGray)
    };
    frame.render_widget(
        Paragraph::new(message)
            .style(message_style)
            .wrap(Wrap { trim: true }),
        message_area,
    );

    frame.render_widget(
        Paragraph::new("Tab/↑↓ move · ←/→ change type · Enter save · Esc cancel")
            .style(Style::new().fg(Color::DarkGray)),
        rows[visible.len() * 3 + 1],
    );

    if let Some(position) = cursor {
        frame.set_cursor_position(position);
    }
}

fn render_confirm(frame: &mut Frame, app: &App) {
    let area = centered_rect(56, 30, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Delete record ")
        .border_style(Style::new().fg(Color::Red));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(record) = app.highlighted_record() else {
        return;
    };
    let domain = app.selected_domain.as_deref().unwrap_or("");
    let text = vec![
        Line::from(vec![
            Span::styled(
                record.record_type.clone(),
                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled(
                relative_name(&record.name, domain),
                Style::new().fg(Color::White),
            ),
        ]),
        Line::from(Span::styled(
            record.content.clone(),
            Style::new().fg(Color::Gray),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "This cannot be undone.",
            Style::new().fg(Color::Red),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "y delete · n cancel",
            Style::new().fg(Color::DarkGray),
        )),
    ];
    frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), inner);
}

fn render_detail(frame: &mut Frame, app: &mut App) {
    let area = centered_rect(78, 78, frame.area());
    frame.render_widget(Clear, area);

    let Some(detail) = &mut app.detail else {
        return;
    };
    let title = format!(" Record detail — {} ", detail.domain);
    let block = Block::bordered()
        .title(title)
        .border_style(Style::new().fg(Color::Cyan));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(inner);
    let content_area = chunks[0];
    let footer_area = chunks[1];

    let label_style = Style::new().fg(Color::Gray);
    let value_style = Style::new().fg(Color::White);
    let heading_style = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);

    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled(format!("{:<10}", "Type"), label_style),
        Span::styled(detail.record.record_type.clone(), value_style),
    ]));
    lines.push(Line::from(vec![
        Span::styled(format!("{:<10}", "Host"), label_style),
        Span::styled(
            relative_name(&detail.record.name, &detail.domain),
            value_style,
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(format!("{:<10}", "TTL"), label_style),
        Span::styled(detail.record.ttl.clone(), value_style),
    ]));
    if let Some(prio) = &detail.record.prio {
        lines.push(Line::from(vec![
            Span::styled(format!("{:<10}", "Priority"), label_style),
            Span::styled(prio.clone(), value_style),
        ]));
    }
    if let Some(notes) = &detail.record.notes {
        lines.push(Line::from(Span::styled("Notes", heading_style)));
        push_wrapped(&mut lines, notes);
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("Answer", heading_style)));
    push_wrapped(&mut lines, &detail.record.content);

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(format!("{:<10}", "Record ID"), label_style),
        Span::styled(detail.record.id.clone(), value_style),
    ]));

    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let line_count = paragraph
        .line_count(content_area.width)
        .min(u16::MAX as usize) as u16;
    let max_scroll = line_count.saturating_sub(content_area.height);
    detail.scroll = detail.scroll.min(max_scroll);
    frame.render_widget(paragraph.scroll((detail.scroll, 0)), content_area);

    let hint = if max_scroll > 0 {
        "↑↓/PgUp/PgDn scroll · e edit · d delete · Esc close"
    } else {
        "e edit · d delete · Esc close"
    };
    frame.render_widget(
        Paragraph::new(hint).style(Style::new().fg(Color::DarkGray)),
        footer_area,
    );
}

fn push_wrapped(lines: &mut Vec<Line<'static>>, value: &str) {
    if value.is_empty() {
        lines.push(Line::from(""));
        return;
    }
    for line in value.lines() {
        lines.push(Line::from(line.to_string()));
    }
}

fn render_status(frame: &mut Frame, app: &App, area: Rect) {
    let (style, prefix) = match &app.status {
        Status::Info(_) => (Style::new().fg(Color::Gray), ""),
        Status::Success(_) => (Style::new().fg(Color::Green), "✓ "),
        Status::Warning(_) => (Style::new().fg(Color::Yellow), "! "),
        Status::Error(_) => (Style::new().fg(Color::Red), "✗ "),
    };
    let mut text = format!("{prefix}{}", app.status.text());
    if app.pending.is_some() {
        text = format!("{} {text}", app.spinner_frame());
    }
    frame.render_widget(Paragraph::new(text).style(style), area);
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    let hints = match app.screen {
        Screen::Domains if app.filter_mode => "type to filter · Enter accept · Esc cancel",
        Screen::Domains => "↑↓ move · Enter open · / filter · r refresh · ? help · q quit",
        Screen::Records => {
            "↑↓ move · Enter detail · a add · e edit · d delete · n dnssec · r refresh · Esc back · q quit"
        }
        Screen::Form => "Tab next · ←/→ change type · Enter save · Esc cancel",
        Screen::ConfirmDelete => "y delete · n cancel",
        Screen::Detail => "↑↓/PgUp/PgDn scroll · e edit · d delete · Esc close",
        Screen::Dnssec => "↑↓ move · a add · d delete · r refresh · Esc back · q quit",
        Screen::DnssecForm => "Tab next · Enter save · Esc cancel",
        Screen::DnssecConfirmDelete => "y delete · n cancel",
    };
    frame.render_widget(
        Paragraph::new(hints).style(Style::new().fg(Color::DarkGray)),
        area,
    );
}

fn render_help(frame: &mut Frame) {
    let area = centered_rect(64, 90, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::bordered()
        .title(" Help ")
        .border_style(Style::new().fg(Color::Cyan));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let heading = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);
    let lines = vec![
        Line::from(Span::styled("Domains", heading)),
        Line::from("  ↑/↓, j/k     move"),
        Line::from("  Enter        open domain"),
        Line::from("  /            filter domains"),
        Line::from("  r            refresh"),
        Line::from(""),
        Line::from(Span::styled("Records", heading)),
        Line::from("  Enter        open record detail"),
        Line::from("  a            add record"),
        Line::from("  e            edit selected record"),
        Line::from("  d            delete selected record"),
        Line::from("  n            open DNSSEC"),
        Line::from("  r            refresh"),
        Line::from("  Esc          back to domains"),
        Line::from(""),
        Line::from(Span::styled("DNSSEC", heading)),
        Line::from("  a            add DS record"),
        Line::from("  d            delete selected"),
        Line::from("  r            refresh"),
        Line::from("  Esc          back to records"),
        Line::from(""),
        Line::from(Span::styled("Record detail", heading)),
        Line::from("  ↑/↓, PgUp/PgDn  scroll"),
        Line::from("  e              edit"),
        Line::from("  d              delete"),
        Line::from("  Esc            close"),
        Line::from(""),
        Line::from(Span::styled("Record form", heading)),
        Line::from("  Tab/↑/↓      move between fields"),
        Line::from("  ←/→          change record type"),
        Line::from("  Enter        save"),
        Line::from("  Esc          cancel"),
        Line::from(""),
        Line::from(Span::styled(
            "? close help · q quit",
            Style::new().fg(Color::DarkGray),
        )),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn empty_area(inner: Rect) -> Rect {
    Rect::new(
        inner.x,
        inner.y.saturating_add(2),
        inner.width,
        inner.height.saturating_sub(2),
    )
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::vertical([
        Constraint::Percentage((100 - percent_y) / 2),
        Constraint::Percentage(percent_y),
        Constraint::Percentage((100 - percent_y) / 2),
    ])
    .split(area);
    let horizontal = Layout::horizontal([
        Constraint::Percentage((100 - percent_x) / 2),
        Constraint::Percentage(percent_x),
        Constraint::Percentage((100 - percent_x) / 2),
    ])
    .split(vertical[1]);
    horizontal[1]
}
