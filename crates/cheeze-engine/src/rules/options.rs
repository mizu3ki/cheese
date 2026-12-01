use serde_json::{Map, Value};

use super::{CompileError, Config, RuleKind};

/// The fields shared by the Route and DNS sections that feed the rule compiler.
pub(super) struct RuleSection<'a> {
    pub(super) rules: &'a [Value],
    pub(super) final_tag: Option<&'a str>,
}

impl<'a> RuleSection<'a> {
    pub(super) fn decode(config: &'a Config, kind: RuleKind) -> Result<Self, CompileError> {
        let section = kind.section();
        let fields = section_field(config.document(), section)
            .filter(|value| !value.is_null())
            .map(|value| object(value).map_err(|error| CompileError::new(section, error)))
            .transpose()?;
        let final_tag = optional_string(
            fields.and_then(|fields| section_field(fields, "final")),
            "final",
        )
        .map_err(|error| CompileError::new(format!("{section}.final"), error))?
        .filter(|tag| !tag.is_empty());
        let rules = optional_rules(fields.and_then(|fields| section_field(fields, "rules")))
            .map_err(|error| CompileError::new(format!("{section}.rules"), error))?;
        Ok(Self { rules, final_tag })
    }
}

pub(super) struct RuleConditionOptions {
    pub(super) shape: RuleShape,
    pub(super) invert: bool,
}

impl RuleConditionOptions {
    pub(super) fn decode(fields: &Map<String, Value>) -> Result<Self, String> {
        let type_name = string(fields, "type")?.unwrap_or_default();
        let invert = match fields.get("invert") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(invert)) => *invert,
            _ => return Err("invert: expected a boolean".into()),
        };
        let shape = match type_name {
            "" | "default" => RuleShape::Default,
            "logical" => RuleShape::Logical,
            _ => return Err(format!("unsupported rule type {type_name:?}")),
        };
        Ok(Self { shape, invert })
    }
}

pub(super) enum RuleShape {
    Default,
    Logical,
}

pub(super) enum LogicalMode {
    And,
    Or,
}

impl LogicalMode {
    pub(super) fn decode(fields: &Map<String, Value>) -> Result<Self, String> {
        match string(fields, "mode")? {
            Some("and") => Ok(Self::And),
            Some("or") => Ok(Self::Or),
            _ => Err("logical mode must be 'and' or 'or'".into()),
        }
    }
}

#[derive(Debug)]
pub(super) struct TextMatchOptions {
    pub(super) field: TextField,
    pub(super) values: Vec<String>,
}

#[derive(Debug)]
pub(super) enum TextField {
    Inbound,
    Protocol,
    AuthUser,
    Domain,
    DomainSuffix,
    DomainKeyword,
}

impl TextMatchOptions {
    pub(super) fn decode(
        key: &str,
        value: &Value,
        kind: Option<RuleKind>,
    ) -> Result<Option<Self>, String> {
        let field = match key {
            "inbound" => TextField::Inbound,
            "protocol" => TextField::Protocol,
            "auth_user" => TextField::AuthUser,
            "domain" => TextField::Domain,
            "domain_suffix" => TextField::DomainSuffix,
            "domain_keyword" => TextField::DomainKeyword,
            _ => return Ok(None),
        };
        if kind.is_none()
            && matches!(
                field,
                TextField::Inbound | TextField::Protocol | TextField::AuthUser
            )
        {
            return Err("unsupported headless match field".into());
        }
        let values = list(value, |value| text(value).map(str::to_owned))?;
        if matches!(field, TextField::Domain | TextField::DomainSuffix)
            && values.iter().any(String::is_empty)
        {
            return Err("empty domain is not supported".into());
        }
        Ok(Some(Self { field, values }))
    }
}

pub(super) fn list<'a, T>(
    value: &'a Value,
    parse: impl Fn(&'a Value) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::Array(values) => values.iter().map(parse).collect(),
        value => parse(value).map(|single| vec![single]),
    }
}

pub(super) fn text(value: &Value) -> Result<&str, String> {
    value.as_str().ok_or_else(|| "expected a string".into())
}

pub(super) fn object(value: &Value) -> Result<&Map<String, Value>, String> {
    value.as_object().ok_or_else(|| "expected an object".into())
}

pub(super) fn string<'a>(
    fields: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>, String> {
    optional_string(fields.get(name), name)
}

fn optional_string<'a>(value: Option<&'a Value>, name: &str) -> Result<Option<&'a str>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(format!("{name}: expected a string")),
    }
}

// Top-level and section structs are decoded by Go's case-insensitive field lookup.
pub(super) fn section_field<'a>(fields: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    fields
        .iter()
        .rev()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

pub(super) fn optional_rules(value: Option<&Value>) -> Result<&[Value], String> {
    match value {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(rules)) => Ok(rules),
        _ => Err("expected an array".into()),
    }
}
