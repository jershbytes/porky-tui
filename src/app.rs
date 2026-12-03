use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::Duration;

use ratatui::Terminal;
use ratatui::backend::Backend;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::api::{
    Client, CreateOutcome, DnsRecord, DnssecEntry, Domain, NewDnssec, NewRecord, RecordsPage,
};
use crate::config::Config;
use crate::record::{
    RecordType, TextField, normalize_host, parse_prio, parse_ttl, relative_name, validate_host,
};
use crate::ui;

#[derive(Debug, Clone)]
pub enum Status {
    Info(String),
    Success(String),
    Warning(String),
    Error(String),
}

impl Status {
    pub fn text(&self) -> &str {
        match self {
            Self::Info(text) | Self::Success(text) | Self::Warning(text) | Self::Error(text) => {
                text
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pending {
    Domains,
    Records,
    Save,
    Delete,
    Dnssec,
    DnssecSave,
    DnssecDelete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Domains,
    Records,
    Form,
    ConfirmDelete,
    Detail,
    Dnssec,
    DnssecForm,
    DnssecConfirmDelete,
}

#[derive(Debug, Clone)]
pub enum FormMode {
    Add,
    Edit { id: String },
}

#[derive(Debug, Clone)]
pub struct DetailView {
    pub record: DnsRecord,
    pub domain: String,
    pub scroll: u16,
}

#[derive(Debug, Clone)]
pub struct DnssecFormState {
    pub key_tag: TextField,
    pub alg: TextField,
    pub digest_type: TextField,
    pub digest: TextField,
    pub focus: usize,
    pub error: Option<String>,
}

impl DnssecFormState {
    pub fn new() -> Self {
        Self {
            key_tag: TextField::default(),
            alg: TextField::new("13"),
            digest_type: TextField::new("2"),
            digest: TextField::default(),
            focus: 0,
            error: None,
        }
    }

    pub fn next_field(&mut self) {
        self.focus = (self.focus + 1) % 4;
    }

    pub fn prev_field(&mut self) {
        self.focus = (self.focus + 3) % 4;
    }

    pub fn field(&self, index: usize) -> Option<&TextField> {
        match index {
            0 => Some(&self.key_tag),
            1 => Some(&self.alg),
            2 => Some(&self.digest_type),
            3 => Some(&self.digest),
            _ => None,
        }
    }

    pub fn field_mut(&mut self) -> Option<&mut TextField> {
        match self.focus {
            0 => Some(&mut self.key_tag),
            1 => Some(&mut self.alg),
            2 => Some(&mut self.digest_type),
            3 => Some(&mut self.digest),
            _ => None,
        }
    }

    pub fn to_record(&self) -> Result<NewDnssec, String> {
        let key_tag = self.key_tag.value.trim().to_string();

        if key_tag.is_empty() {
            return Err("Key tag cannot be empty".to_string());
        }
        key_tag
            .parse::<u16>()
            .map_err(|_| "Key tag must be a number from 0 to 65535".to_string())?;

        let alg = self.alg.value.trim().to_string();
        if alg.is_empty() {
            return Err("Algorithm cannot be empty".to_string());
        }
        alg.parse::<u8>()
            .map_err(|_| "Algorithm must be a number from 0 to 255".to_string())?;

        let digest_type = self.digest_type.value.trim().to_string();
        if digest_type.is_empty() {
            return Err("Digest type cannot be empty".to_string());
        }
        digest_type
            .parse::<u8>()
            .map_err(|_| "Digest type must be a number from 0 to 255".to_string())?;

        let digest = self.digest.value.trim().to_string();
        if digest.is_empty() {
            return Err("Digest cannot be empty".to_string());
        }
        if !digest.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Digest must be hexadecimal".to_string());
        }
        if !digest.len().is_multiple_of(2) {
            return Err("Digest must have an even number of hex characters".to_string());
        }

        Ok(NewDnssec {
            key_tag,
            alg,
            digest_type,
            digest,
        })
    }
}

impl Default for DnssecFormState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct FormState {
    pub record_type: RecordType,
    pub host: TextField,
    pub content: TextField,
    pub ttl: TextField,
    pub prio: TextField,
    pub notes: TextField,
    pub focus: usize,
    pub error: Option<String>,
}

impl FormState {
    pub fn add(default_ttl: u32) -> Self {
        Self {
            record_type: RecordType::A,
            host: TextField::default(),
            content: TextField::default(),
            ttl: TextField::new(default_ttl.to_string()),
            prio: TextField::new("10"),
            notes: TextField::default(),
            focus: 1,
            error: None,
        }
    }

    pub fn edit(
        record: &DnsRecord,
        record_type: RecordType,
        domain: &str,
        default_ttl: u32,
    ) -> Self {
        let ttl = if record.ttl.trim().is_empty() {
            default_ttl.to_string()
        } else {
            record.ttl.clone()
        };
        Self {
            record_type,
            host: TextField::new(relative_name(&record.name, domain)),
            content: TextField::new(record.content.clone()),
            ttl: TextField::new(ttl),
            prio: TextField::new(record.prio.clone().unwrap_or_else(|| "10".to_string())),
            notes: TextField::new(record.notes.clone().unwrap_or_default()),
            focus: 1,
            error: None,
        }
    }

    pub fn visible_fields(&self) -> Vec<usize> {
        (0..6)
            .filter(|&index| index != 4 || self.record_type.needs_priority())
            .collect()
    }

    pub fn next_field(&mut self) {
        let visible = self.visible_fields();
        if let Some(position) = visible.iter().position(|&index| index == self.focus) {
            self.focus = visible[(position + 1) % visible.len()];
        } else {
            self.focus = visible[0];
        }
    }

    pub fn prev_field(&mut self) {
        let visible = self.visible_fields();
        if let Some(position) = visible.iter().position(|&index| index == self.focus) {
            self.focus = visible[(position + visible.len() - 1) % visible.len()];
        } else {
            self.focus = visible[0];
        }
    }

    pub fn field(&self, index: usize) -> Option<&TextField> {
        match index {
            1 => Some(&self.host),
            2 => Some(&self.content),
            3 => Some(&self.ttl),
            4 => Some(&self.prio),
            5 => Some(&self.notes),
            _ => None,
        }
    }

    pub fn field_mut(&mut self) -> Option<&mut TextField> {
        match self.focus {
            1 => Some(&mut self.host),
            2 => Some(&mut self.content),
            3 => Some(&mut self.ttl),
            4 => Some(&mut self.prio),
            5 => Some(&mut self.notes),
            _ => None,
        }
    }

    pub fn cycle_type(&mut self, forward: bool) {
        let position = RecordType::ALL
            .iter()
            .position(|&record_type| record_type == self.record_type)
            .unwrap_or(0);
        let length = RecordType::ALL.len();
        self.record_type = if forward {
            RecordType::ALL[(position + 1) % length]
        } else {
            RecordType::ALL[(position + length - 1) % length]
        };
        if !self.record_type.needs_priority() && self.focus == 4 {
            self.focus = 5;
        }
    }

    pub fn to_record(&self, domain: &str, default_ttl: u32) -> Result<NewRecord, String> {
        let content = self.content.value.trim().to_string();
        self.record_type.validate_content(&content)?;

        let host = normalize_host(&self.host.value, domain);
        validate_host(&host)?;

        let ttl = parse_ttl(&self.ttl.value, default_ttl)?;
        let prio = if self.record_type.needs_priority() {
            Some(parse_prio(&self.prio.value, 10)?)
        } else {
            None
        };
        let notes = {
            let notes = self.notes.value.trim();
            if notes.is_empty() {
                None
            } else {
                Some(notes.to_string())
            }
        };

        Ok(NewRecord {
            name: host,
            record_type: self.record_type,
            content,
            ttl,
            prio,
            notes,
        })
    }
}

enum ApiEvent {
    Domains(Result<Vec<Domain>, String>),
    Records(Result<RecordsPage, String>),
    Saved(Result<CreateOutcome, String>),
    Deleted(Result<Vec<String>, String>),
    Dnssec(Result<Vec<DnssecEntry>, String>),
    DnssecSaved(Result<CreateOutcome, String>),
    DnssecDeleted(Result<Vec<String>, String>),
}

pub struct App {
    pub client: Arc<Client>,
    pub config: Config,
    pub domains: Vec<Domain>,
    pub filtered_domains: Vec<usize>,
    pub domain_cursor: usize,
    pub domain_filter: String,
    pub filter_mode: bool,
    pub selected_domain: Option<String>,
    pub records: Vec<DnsRecord>,
    pub records_cloudflare: Option<String>,
    pub record_cursor: usize,
    pub screen: Screen,
    pub form: FormState,
    pub form_mode: FormMode,
    pub detail: Option<DetailView>,
    pub confirm: Option<usize>,
    pub dnssec_records: Vec<DnssecEntry>,
    pub dnssec_cursor: usize,
    pub dnssec_form: DnssecFormState,
    pub dnssec_confirm: Option<usize>,
    pub status: Status,
    pub pending: Option<Pending>,
    pub spinner: usize,
    pub help: bool,
    pub should_quit: bool,
    pub permission_warning: Option<String>,
    load_status: Option<Status>,
    rx: Receiver<ApiEvent>,
    tx: Sender<ApiEvent>,
}

impl App {
    pub fn new(client: Arc<Client>, config: Config) -> Self {
        let (tx, rx) = mpsc::channel();
        let permission_warning = config.permission_warning();
        let mut app = Self {
            client,
            form: FormState::add(config.default_ttl),
            config,
            domains: Vec::new(),
            filtered_domains: Vec::new(),
            domain_cursor: 0,
            domain_filter: String::new(),
            filter_mode: false,
            selected_domain: None,
            records: Vec::new(),
            records_cloudflare: None,
            record_cursor: 0,
            screen: Screen::Domains,
            form_mode: FormMode::Add,
            detail: None,
            confirm: None,
            dnssec_records: Vec::new(),
            dnssec_cursor: 0,
            dnssec_form: DnssecFormState::new(),
            dnssec_confirm: None,
            status: Status::Info("Connecting to Porkbun…".to_string()),
            pending: None,
            spinner: 0,
            help: false,
            should_quit: false,
            permission_warning,
            load_status: None,
            rx,
            tx,
        };
        app.refresh_domains();
        app
    }

    pub fn run<B: Backend>(&mut self, terminal: &mut Terminal<B>) -> Result<(), String> {
        // Read terminal input on its own thread. The main loop uses a
        // recv_timeout so it stays responsive and never blocks on crossterm's
        // poll implementation.
        let (input_tx, input_rx) = mpsc::channel();
        thread::spawn(move || {
            while let Ok(event) = event::read() {
                if input_tx.send(event).is_err() {
                    break;
                }
            }
        });

        loop {
            self.drain_events();
            terminal
                .draw(|frame| ui::draw(frame, self))
                .map_err(|err| err.to_string())?;

            match input_rx.try_recv() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                    self.handle_key(key);
                }
                Ok(Event::Paste(text)) => {
                    self.handle_paste(text);
                }
                Ok(_) => {}
                Err(TryRecvError::Empty) => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(TryRecvError::Disconnected) => break,
            }

            self.spinner = self.spinner.wrapping_add(1);
            if self.should_quit {
                break;
            }
        }
        Ok(())
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        if self.help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')
            ) {
                self.help = false;
            }
            return;
        }

        match self.screen {
            Screen::Form => self.handle_form_key(key),
            Screen::ConfirmDelete => self.handle_confirm_key(key),
            Screen::Detail => self.handle_detail_key(key),
            Screen::Dnssec => self.handle_dnssec_key(key),
            Screen::DnssecForm => self.handle_dnssec_form_key(key),
            Screen::DnssecConfirmDelete => self.handle_dnssec_confirm_key(key),
            Screen::Domains if self.filter_mode => self.handle_filter_key(key),
            Screen::Domains => self.handle_domains_key(key),
            Screen::Records => self.handle_records_key(key),
        }
    }

    pub fn handle_paste(&mut self, text: String) {
        if self.screen == Screen::Form {
            if let Some(field) = self.form.field_mut() {
                for character in text.chars() {
                    field.insert(if character == '\n' || character == '\r' {
                        ' '
                    } else {
                        character
                    });
                }
            }
        } else if self.screen == Screen::Domains && self.filter_mode {
            for character in text.chars() {
                if !character.is_control() {
                    self.domain_filter.push(character);
                }
            }
            self.apply_filter();
        }
    }

    pub fn highlighted_record(&self) -> Option<&DnsRecord> {
        self.records.get(self.record_cursor)
    }

    pub fn spinner_frame(&self) -> char {
        const FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
        FRAMES[self.spinner % FRAMES.len()]
    }

    fn handle_domains_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.domain_cursor = self.domain_cursor.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.domain_cursor + 1 < self.filtered_domains.len() {
                    self.domain_cursor += 1;
                }
            }
            KeyCode::PageUp => {
                self.domain_cursor = self.domain_cursor.saturating_sub(10);
            }
            KeyCode::PageDown => {
                self.domain_cursor =
                    (self.domain_cursor + 10).min(self.filtered_domains.len().saturating_sub(1));
            }
            KeyCode::Home => self.domain_cursor = 0,
            KeyCode::End => {
                self.domain_cursor = self.filtered_domains.len().saturating_sub(1);
            }
            KeyCode::Enter => self.open_selected_domain(),
            KeyCode::Char('/') => self.filter_mode = true,
            KeyCode::Esc => {
                if !self.domain_filter.is_empty() {
                    self.domain_filter.clear();
                    self.apply_filter();
                }
            }
            KeyCode::Char('r') => self.refresh_domains(),
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('q') => self.should_quit = true,
            _ => {}
        }
    }

    fn handle_filter_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => self.filter_mode = false,
            KeyCode::Backspace => {
                self.domain_filter.pop();
                self.apply_filter();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.domain_filter.clear();
                self.apply_filter();
            }
            KeyCode::Up => {
                self.domain_cursor = self.domain_cursor.saturating_sub(1);
            }
            KeyCode::Down => {
                if self.domain_cursor + 1 < self.filtered_domains.len() {
                    self.domain_cursor += 1;
                }
            }
            KeyCode::Char(character) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.domain_filter.push(character);
                self.apply_filter();
            }
            _ => {}
        }
    }

    fn handle_records_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.record_cursor = self.record_cursor.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.record_cursor + 1 < self.records.len() {
                    self.record_cursor += 1;
                }
            }
            KeyCode::PageUp => {
                self.record_cursor = self.record_cursor.saturating_sub(10);
            }
            KeyCode::PageDown => {
                self.record_cursor =
                    (self.record_cursor + 10).min(self.records.len().saturating_sub(1));
            }
            KeyCode::Home => self.record_cursor = 0,
            KeyCode::End => {
                self.record_cursor = self.records.len().saturating_sub(1);
            }
            KeyCode::Enter => self.open_detail(),
            KeyCode::Char('a') => self.open_add_form(),
            KeyCode::Char('e') => self.open_edit_form(),
            KeyCode::Char('d') => {
                if !self.records.is_empty() {
                    self.confirm = Some(self.record_cursor);
                    self.screen = Screen::ConfirmDelete;
                }
            }
            KeyCode::Char('r') => self.refresh_records(None),
            KeyCode::Char('n') => self.open_dnssec(),
            KeyCode::Esc => {
                self.screen = Screen::Domains;
                self.selected_domain = None;
                self.records.clear();
                self.records_cloudflare = None;
                self.record_cursor = 0;
            }
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('q') => self.should_quit = true,
            _ => {}
        }
    }

    fn handle_form_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.screen = Screen::Records;
                self.form.error = None;
            }
            KeyCode::Tab => self.form.next_field(),
            KeyCode::BackTab => self.form.prev_field(),
            KeyCode::Up => self.form.prev_field(),
            KeyCode::Down => self.form.next_field(),
            KeyCode::Left => {
                if self.form.focus == 0 {
                    self.form.cycle_type(false);
                } else if let Some(field) = self.form.field_mut() {
                    field.left();
                }
            }
            KeyCode::Right => {
                if self.form.focus == 0 {
                    self.form.cycle_type(true);
                } else if let Some(field) = self.form.field_mut() {
                    field.right();
                }
            }
            KeyCode::Home => {
                if let Some(field) = self.form.field_mut() {
                    field.home();
                }
            }
            KeyCode::End => {
                if let Some(field) = self.form.field_mut() {
                    field.end();
                }
            }
            KeyCode::Backspace => {
                if let Some(field) = self.form.field_mut() {
                    field.backspace();
                }
            }
            KeyCode::Delete => {
                if let Some(field) = self.form.field_mut() {
                    field.delete();
                }
            }
            KeyCode::Char('s') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.submit_form();
            }
            KeyCode::Enter => self.submit_form(),
            KeyCode::Char(character) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                if self.form.focus == 0 {
                    if let Some(found) = RecordType::ALL.iter().copied().find(|record_type| {
                        record_type
                            .as_str()
                            .starts_with(character.to_ascii_uppercase())
                    }) {
                        self.form.record_type = found;
                    }
                } else if let Some(field) = self.form.field_mut() {
                    field.insert(character);
                }
            }
            _ => {}
        }
    }

    fn handle_confirm_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => self.start_delete(),
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                self.confirm = None;
                self.screen = Screen::Records;
            }
            _ => {}
        }
    }

    fn handle_detail_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => {
                self.detail = None;
                self.screen = Screen::Records;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(detail) = &mut self.detail {
                    detail.scroll = detail.scroll.saturating_sub(1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(detail) = &mut self.detail {
                    detail.scroll = detail.scroll.saturating_add(1);
                }
            }
            KeyCode::PageUp => {
                if let Some(detail) = &mut self.detail {
                    detail.scroll = detail.scroll.saturating_sub(10);
                }
            }
            KeyCode::PageDown => {
                if let Some(detail) = &mut self.detail {
                    detail.scroll = detail.scroll.saturating_add(10);
                }
            }
            KeyCode::Home => {
                if let Some(detail) = &mut self.detail {
                    detail.scroll = 0;
                }
            }
            KeyCode::End => {
                if let Some(detail) = &mut self.detail {
                    detail.scroll = u16::MAX;
                }
            }
            KeyCode::Char('e') => {
                self.detail = None;
                self.screen = Screen::Records;
                self.open_edit_form();
            }
            KeyCode::Char('d') => {
                self.detail = None;
                self.screen = Screen::Records;
                if !self.records.is_empty() {
                    self.confirm = Some(self.record_cursor);
                    self.screen = Screen::ConfirmDelete;
                }
            }
            _ => {}
        }
    }

    fn open_detail(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let Some(record) = self.records.get(self.record_cursor).cloned() else {
            return;
        };
        self.detail = Some(DetailView {
            record,
            domain: self.selected_domain.clone().unwrap_or_default(),
            scroll: 0,
        });
        self.screen = Screen::Detail;
    }

    fn open_selected_domain(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let Some((name, api_access, not_local)) = self
            .filtered_domains
            .get(self.domain_cursor)
            .and_then(|&index| self.domains.get(index))
            .map(|domain| {
                (
                    domain.name().to_string(),
                    domain.api_access,
                    domain.not_local,
                )
            })
        else {
            return;
        };

        if api_access == Some(0) {
            self.status = Status::Warning(format!(
                "{name} is not opted in to API access. Enable it at porkbun.com/account/api."
            ));
            return;
        }

        self.selected_domain = Some(name);
        self.screen = Screen::Records;
        self.records.clear();
        self.records_cloudflare = None;
        self.record_cursor = 0;
        let status = if not_local == Some(1) {
            Some(Status::Warning(
                "This domain is externally managed; DNS writes may not change what resolves."
                    .to_string(),
            ))
        } else {
            None
        };
        self.refresh_records(status);
    }

    fn open_add_form(&mut self) {
        if self.pending.is_some() {
            return;
        }
        self.form = FormState::add(self.config.default_ttl);
        self.form_mode = FormMode::Add;
        self.screen = Screen::Form;
        self.status = Status::Info("New record".to_string());
    }

    fn open_edit_form(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let Some(record) = self.records.get(self.record_cursor).cloned() else {
            return;
        };
        let Some(record_type) = RecordType::from_str(&record.record_type) else {
            self.status = Status::Error(format!("Unsupported record type: {}", record.record_type));
            return;
        };
        let domain = self.selected_domain.clone().unwrap_or_default();
        self.form = FormState::edit(&record, record_type, &domain, self.config.default_ttl);
        self.form_mode = FormMode::Edit {
            id: record.id.clone(),
        };
        self.screen = Screen::Form;
        self.status = Status::Info("Edit record".to_string());
    }

    fn submit_form(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let Some(domain) = self.selected_domain.clone() else {
            self.status = Status::Error("No domain selected".to_string());
            return;
        };
        let record = match self.form.to_record(&domain, self.config.default_ttl) {
            Ok(record) => record,
            Err(error) => {
                self.form.error = Some(error.clone());
                self.status = Status::Error(error);
                return;
            }
        };

        self.pending = Some(Pending::Save);
        self.form.error = None;
        self.status = Status::Info(
            match &self.form_mode {
                FormMode::Add => "Creating record…",
                FormMode::Edit { .. } => "Updating record…",
            }
            .to_string(),
        );

        let client = Arc::clone(&self.client);
        let tx = self.tx.clone();
        let mode = self.form_mode.clone();
        thread::spawn(move || {
            let result = match mode {
                FormMode::Add => client.create_record(&domain, &record),
                FormMode::Edit { id } => client.edit_record(&domain, &id, &record),
            };
            let _ = tx.send(ApiEvent::Saved(result.map_err(|err| err.to_string())));
        });
    }

    fn start_delete(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let Some(index) = self.confirm.take() else {
            return;
        };
        let Some(record) = self.records.get(index).cloned() else {
            return;
        };
        let Some(domain) = self.selected_domain.clone() else {
            return;
        };

        self.screen = Screen::Records;
        self.pending = Some(Pending::Delete);
        self.status = Status::Info(format!("Deleting {} record…", record.record_type));

        let client = Arc::clone(&self.client);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = client.delete_record(&domain, &record.id);
            let _ = tx.send(ApiEvent::Deleted(result.map_err(|err| err.to_string())));
        });
    }

    fn open_dnssec(&mut self) {
        if self.pending.is_some() || self.selected_domain.is_none() {
            return;
        }
        self.screen = Screen::Dnssec;
        self.dnssec_records.clear();
        self.dnssec_cursor = 0;
        self.refresh_dnssec(None);
    }

    fn refresh_dnssec(&mut self, keep_status: Option<Status>) {
        if self.pending.is_some() {
            return;
        }
        let Some(domain) = self.selected_domain.clone() else {
            return;
        };
        self.pending = Some(Pending::Dnssec);
        self.load_status = keep_status.clone();
        self.status = keep_status
            .unwrap_or_else(|| Status::Info(format!("Loading DNSSEC records for {domain}…")));

        let client = Arc::clone(&self.client);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = client.list_dnssec(&domain);
            let _ = tx.send(ApiEvent::Dnssec(result.map_err(|err| err.to_string())));
        });
    }

    fn handle_dnssec_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.dnssec_cursor = self.dnssec_cursor.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.dnssec_cursor + 1 < self.dnssec_records.len() {
                    self.dnssec_cursor += 1;
                }
            }
            KeyCode::PageUp => {
                self.dnssec_cursor = self.dnssec_cursor.saturating_sub(10);
            }
            KeyCode::PageDown => {
                self.dnssec_cursor =
                    (self.dnssec_cursor + 10).min(self.dnssec_records.len().saturating_sub(1));
            }
            KeyCode::Home => self.dnssec_cursor = 0,
            KeyCode::End => {
                self.dnssec_cursor = self.dnssec_records.len().saturating_sub(1);
            }
            KeyCode::Char('a') => self.open_dnssec_form(),
            KeyCode::Char('d') => {
                if self.pending.is_none() && !self.dnssec_records.is_empty() {
                    self.dnssec_confirm = Some(self.dnssec_cursor);
                    self.screen = Screen::DnssecConfirmDelete;
                }
            }
            KeyCode::Char('r') => self.refresh_dnssec(None),
            KeyCode::Esc => {
                self.screen = Screen::Records;
                self.dnssec_records.clear();
                self.dnssec_cursor = 0;
            }
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('q') => self.should_quit = true,
            _ => {}
        }
    }

    fn open_dnssec_form(&mut self) {
        if self.pending.is_some() {
            return;
        }
        self.dnssec_form = DnssecFormState::new();
        self.screen = Screen::DnssecForm;
        self.status = Status::Info("New DNSSEC record".to_string());
    }

    fn handle_dnssec_form_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.screen = Screen::Dnssec;
                self.dnssec_form.error = None;
            }
            KeyCode::Tab => self.dnssec_form.next_field(),
            KeyCode::BackTab => self.dnssec_form.prev_field(),
            KeyCode::Up => self.dnssec_form.prev_field(),
            KeyCode::Down => self.dnssec_form.next_field(),
            KeyCode::Left => {
                if let Some(field) = self.dnssec_form.field_mut() {
                    field.left();
                }
            }
            KeyCode::Right => {
                if let Some(field) = self.dnssec_form.field_mut() {
                    field.right();
                }
            }
            KeyCode::Home => {
                if let Some(field) = self.dnssec_form.field_mut() {
                    field.home();
                }
            }
            KeyCode::End => {
                if let Some(field) = self.dnssec_form.field_mut() {
                    field.end();
                }
            }
            KeyCode::Backspace => {
                if let Some(field) = self.dnssec_form.field_mut() {
                    field.backspace();
                }
            }
            KeyCode::Delete => {
                if let Some(field) = self.dnssec_form.field_mut() {
                    field.delete();
                }
            }
            KeyCode::Char('s') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.submit_dnssec_form();
            }
            KeyCode::Enter => self.submit_dnssec_form(),
            KeyCode::Char(character) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                if let Some(field) = self.dnssec_form.field_mut() {
                    field.insert(character);
                }
            }
            _ => {}
        }
    }

    fn submit_dnssec_form(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let Some(domain) = self.selected_domain.clone() else {
            self.status = Status::Error("No domain selected".to_string());
            return;
        };
        let record = match self.dnssec_form.to_record() {
            Ok(record) => record,
            Err(error) => {
                self.dnssec_form.error = Some(error.clone());
                self.status = Status::Error(error);
                return;
            }
        };

        self.pending = Some(Pending::DnssecSave);
        self.dnssec_form.error = None;
        self.status = Status::Info("Creating DNSSEC record…".to_string());

        let client = Arc::clone(&self.client);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = client.create_dnssec(&domain, &record);
            let _ = tx.send(ApiEvent::DnssecSaved(result.map_err(|err| err.to_string())));
        });
    }

    fn handle_dnssec_confirm_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => self.start_dnssec_delete(),
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                self.dnssec_confirm = None;
                self.screen = Screen::Dnssec;
            }
            _ => {}
        }
    }

    fn start_dnssec_delete(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let Some(index) = self.dnssec_confirm.take() else {
            return;
        };
        let Some(entry) = self.dnssec_records.get(index).cloned() else {
            return;
        };
        let Some(domain) = self.selected_domain.clone() else {
            return;
        };

        self.screen = Screen::Dnssec;
        self.pending = Some(Pending::DnssecDelete);
        self.status = Status::Info(format!("Deleting DNSSEC record {}…", entry.key_tag));

        let client = Arc::clone(&self.client);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = client.delete_dnssec(&domain, &entry.key_tag);
            let _ = tx.send(ApiEvent::DnssecDeleted(
                result.map_err(|err| err.to_string()),
            ));
        });
    }

    fn refresh_domains(&mut self) {
        if self.pending.is_some() {
            return;
        }
        self.pending = Some(Pending::Domains);
        self.status = Status::Info("Loading domains…".to_string());

        let client = Arc::clone(&self.client);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = client.ping().and_then(|()| client.list_domains());
            let _ = tx.send(ApiEvent::Domains(result.map_err(|err| err.to_string())));
        });
    }

    fn refresh_records(&mut self, keep_status: Option<Status>) {
        if self.pending.is_some() {
            return;
        }
        let Some(domain) = self.selected_domain.clone() else {
            return;
        };
        self.pending = Some(Pending::Records);
        self.load_status = keep_status.clone();
        self.status =
            keep_status.unwrap_or_else(|| Status::Info(format!("Loading records for {domain}…")));

        let client = Arc::clone(&self.client);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = client.list_records(&domain);
            let _ = tx.send(ApiEvent::Records(result.map_err(|err| err.to_string())));
        });
    }

    fn apply_filter(&mut self) {
        let query = self.domain_filter.trim().to_ascii_lowercase();
        self.filtered_domains = self
            .domains
            .iter()
            .enumerate()
            .filter(|(_, domain)| {
                query.is_empty() || domain.name().to_ascii_lowercase().contains(&query)
            })
            .map(|(index, _)| index)
            .collect();
        if self.domain_cursor >= self.filtered_domains.len() {
            self.domain_cursor = self.filtered_domains.len().saturating_sub(1);
        }
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.rx.try_recv() {
            self.on_api(event);
        }
    }

    fn on_api(&mut self, event: ApiEvent) {
        match event {
            ApiEvent::Domains(Ok(mut domains)) => {
                domains.sort_by(|a, b| {
                    a.name()
                        .to_ascii_lowercase()
                        .cmp(&b.name().to_ascii_lowercase())
                });
                self.domains = domains;
                self.pending = None;
                self.apply_filter();
                self.domain_cursor = 0;

                let count = self.domains.len();
                self.status = if let Some(warning) = &self.permission_warning {
                    Status::Warning(warning.clone())
                } else if count == 0 {
                    Status::Warning(
                        "No domains found. Check that your key can read domains and that API access is enabled."
                            .to_string(),
                    )
                } else {
                    Status::Info(format!(
                        "{count} domain{}",
                        if count == 1 { "" } else { "s" }
                    ))
                };
            }
            ApiEvent::Domains(Err(error)) => {
                self.pending = None;
                self.status = Status::Error(error);
            }
            ApiEvent::Records(Ok(page)) => {
                self.records = page.records;
                self.records.sort_by(|a, b| {
                    a.record_type
                        .cmp(&b.record_type)
                        .then_with(|| a.name.cmp(&b.name))
                        .then_with(|| a.content.cmp(&b.content))
                });
                self.record_cursor = self.record_cursor.min(self.records.len().saturating_sub(1));
                self.records_cloudflare = page.cloudflare;
                self.pending = None;

                let count = self.records.len();
                self.status = match self.load_status.take() {
                    Some(status) => status,
                    None if self.records_cloudflare.as_deref() == Some("enabled") => {
                        Status::Warning(
                            "Cloudflare proxy is enabled for this domain; DNS writes may not change what resolves."
                                .to_string(),
                        )
                    }
                    None => Status::Info(format!(
                        "{count} record{}",
                        if count == 1 { "" } else { "s" }
                    )),
                };
            }
            ApiEvent::Records(Err(error)) => {
                self.pending = None;
                self.load_status = None;
                self.status = Status::Error(error);
            }
            ApiEvent::Saved(Ok(outcome)) => {
                self.pending = None;
                self.screen = Screen::Records;
                self.form.error = None;
                let status = if outcome.warnings.is_empty() {
                    Status::Success(outcome.message)
                } else {
                    Status::Warning(format!(
                        "{} — {}",
                        outcome.message,
                        outcome.warnings.join("; ")
                    ))
                };
                self.refresh_records(Some(status));
            }
            ApiEvent::Saved(Err(error)) => {
                self.pending = None;
                self.form.error = Some(error.clone());
                self.status = Status::Error(error);
            }
            ApiEvent::Deleted(Ok(warnings)) => {
                self.pending = None;
                self.screen = Screen::Records;
                let status = if warnings.is_empty() {
                    Status::Success("Record deleted".to_string())
                } else {
                    Status::Warning(format!("Record deleted — {}", warnings.join("; ")))
                };
                self.refresh_records(Some(status));
            }
            ApiEvent::Deleted(Err(error)) => {
                self.pending = None;
                self.status = Status::Error(error);
            }
            ApiEvent::Dnssec(Ok(entries)) => {
                self.dnssec_records = entries;
                self.dnssec_cursor = self
                    .dnssec_cursor
                    .min(self.dnssec_records.len().saturating_sub(1));
                self.pending = None;
                let count = self.dnssec_records.len();
                self.status = match self.load_status.take() {
                    Some(status) => status,
                    None => Status::Info(format!(
                        "{count} DNSSEC record{}",
                        if count == 1 { "" } else { "s" }
                    )),
                };
            }
            ApiEvent::Dnssec(Err(error)) => {
                self.pending = None;
                self.load_status = None;
                self.status = Status::Error(error);
            }
            ApiEvent::DnssecSaved(Ok(outcome)) => {
                self.pending = None;
                self.screen = Screen::Dnssec;
                self.dnssec_form.error = None;
                let status = if outcome.warnings.is_empty() {
                    Status::Success(outcome.message)
                } else {
                    Status::Warning(format!(
                        "{} — {}",
                        outcome.message,
                        outcome.warnings.join("; ")
                    ))
                };
                self.refresh_dnssec(Some(status));
            }
            ApiEvent::DnssecSaved(Err(error)) => {
                self.pending = None;
                self.dnssec_form.error = Some(error.clone());
                self.status = Status::Error(error);
            }
            ApiEvent::DnssecDeleted(Ok(warnings)) => {
                self.pending = None;
                self.screen = Screen::Dnssec;
                let status = if warnings.is_empty() {
                    Status::Success("DNSSEC record deleted".to_string())
                } else {
                    Status::Warning(format!("DNSSEC record deleted — {}", warnings.join("; ")))
                };
                self.refresh_dnssec(Some(status));
            }
            ApiEvent::DnssecDeleted(Err(error)) => {
                self.pending = None;
                self.status = Status::Error(error);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnssec_form_defaults_to_ecdsa_sha256() {
        let form = DnssecFormState::new();
        assert_eq!(form.alg.value, "13");
        assert_eq!(form.digest_type.value, "2");
    }

    #[test]
    fn dnssec_form_builds_record() {
        let mut form = DnssecFormState::new();
        form.key_tag = TextField::new("12345");
        form.digest = TextField::new("ABCDEF");
        let record = form.to_record().unwrap();
        assert_eq!(record.key_tag, "12345");
        assert_eq!(record.alg, "13");
        assert_eq!(record.digest_type, "2");
        assert_eq!(record.digest, "ABCDEF");
    }

    #[test]
    fn dnssec_form_rejects_bad_key_tag() {
        let mut form = DnssecFormState::new();
        form.key_tag = TextField::new("nope");
        form.digest = TextField::new("ABCDEF");
        assert!(form.to_record().unwrap_err().contains("Key tag"));
    }

    #[test]
    fn dnssec_form_rejects_non_hex_digest() {
        let mut form = DnssecFormState::new();
        form.key_tag = TextField::new("12345");
        form.digest = TextField::new("nothex");
        assert!(form.to_record().unwrap_err().contains("hexadecimal"));
    }

    #[test]
    fn dnssec_form_rejects_odd_digest() {
        let mut form = DnssecFormState::new();
        form.key_tag = TextField::new("12345");
        form.digest = TextField::new("ABC");
        assert!(form.to_record().unwrap_err().contains("even"));
    }
}
