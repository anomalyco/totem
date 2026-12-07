//! Clean-room declarative JSON `value_template` extractor for Home Assistant MQTT Discovery.
//!
//! Evaluates the declarative subset of HA templates safely inside the adapter without
//! embedding an arbitrary code-execution engine:
//! - `{{ value_json.field.nested }}`
//! - `{{ value_json['field'] }}` / `{{ value_json["field"] }}`
//! - `{{ value_json.items[0].temp }}`
//! - `{{ value }}`
//! - Piped filters: `float`, `int`, `round(n)`, `lower`, `upper`, `trim`, `string`, `bool`,
//!   `abs`, `default(x)`, `multiply(n)`
//! - Simple arithmetic (`+`, `-`, `*`, `/`) on numeric values
//! - Simple inline conditionals (`{{ 'ON' if value_json.x == 1 else 'OFF' }}`)
//! - Block conditionals (`{% if value_json.x == 'y' %}A{% else %}B{% endif %}`)
//!
//! Hardened against hostile remote MQTT payloads: enforces strict length and recursion
//! bounds, checks string bounds before unquoting, and iterates strictly on UTF-8 char
//! boundaries (zero panics on arbitrary bytes or non-ASCII text).

use serde_json::Value;
use thiserror::Error;

/// Maximum accepted template length in bytes.
pub const MAX_TEMPLATE_LEN: usize = 2048;

/// Maximum expression/template recursion depth.
pub const MAX_TEMPLATE_DEPTH: usize = 16;

/// Errors returned when evaluating a `value_template`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TemplateError {
    #[error("unsupported value_template syntax: {0}")]
    UnsupportedTemplate(String),
    #[error("template exceeds safety limit: {0}")]
    LimitExceeded(String),
    #[error("payload is not valid JSON for value_json access: {0}")]
    InvalidJson(String),
    #[error("field '{0}' not found in payload")]
    FieldNotFound(String),
    #[error("invalid expression in value_template: {0}")]
    InvalidExpression(String),
}

/// Evaluates a declarative HA MQTT `value_template` against a raw UTF-8 MQTT payload.
pub fn evaluate_value_template(template: &str, raw_payload: &str) -> Result<Value, TemplateError> {
    if template.len() > MAX_TEMPLATE_LEN {
        return Err(TemplateError::LimitExceeded(format!(
            "template length {} exceeds max {MAX_TEMPLATE_LEN}",
            template.len()
        )));
    }
    evaluate_template_depth(template, raw_payload, 0)
}

fn check_depth(depth: usize) -> Result<(), TemplateError> {
    if depth > MAX_TEMPLATE_DEPTH {
        Err(TemplateError::LimitExceeded(format!(
            "recursion depth exceeded max {MAX_TEMPLATE_DEPTH}"
        )))
    } else {
        Ok(())
    }
}

fn evaluate_template_depth(
    template: &str,
    raw_payload: &str,
    depth: usize,
) -> Result<Value, TemplateError> {
    check_depth(depth)?;
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Ok(Value::String(raw_payload.to_string()));
    }

    // Handle simple `{% if <cond> %}<then>{% else %}<else>{% endif %}` blocks.
    if trimmed.starts_with("{%") {
        return eval_if_block(trimmed, raw_payload, depth + 1);
    }

    // Check for unsupported block tags mixed into template.
    if trimmed.contains("{%") {
        return Err(TemplateError::UnsupportedTemplate(trimmed.to_string()));
    }

    // Single `{{ expr }}` spanning the whole template preserves native JSON types (number/bool/etc).
    if let Some(inner) = trimmed
        .strip_prefix("{{")
        .and_then(|s| s.strip_suffix("}}"))
        .filter(|inner| !inner.contains("{{") && !inner.contains("}}"))
    {
        return eval_expression(inner.trim(), raw_payload, depth + 1);
    }

    // Otherwise interpolate one or more `{{ expr }}` spans into a string.
    if !trimmed.contains("{{") {
        return Ok(Value::String(trimmed.to_string()));
    }

    let mut out = String::new();
    let mut rest = trimmed;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err(TemplateError::InvalidExpression(
                "unclosed '{{' delimiter".to_string(),
            ));
        };
        let expr = after_open[..end].trim();
        let val = eval_expression(expr, raw_payload, depth + 1)?;
        out.push_str(&value_to_string(&val));
        rest = &after_open[end + 2..];
    }
    out.push_str(rest);
    Ok(Value::String(out))
}

fn eval_if_block(template: &str, raw_payload: &str, depth: usize) -> Result<Value, TemplateError> {
    check_depth(depth)?;
    let after_start = template
        .strip_prefix("{%")
        .ok_or_else(|| TemplateError::UnsupportedTemplate(template.to_string()))?;
    let cond_end = after_start
        .find("%}")
        .ok_or_else(|| TemplateError::UnsupportedTemplate(template.to_string()))?;
    let header = after_start[..cond_end].trim();
    let cond = header
        .strip_prefix("if ")
        .ok_or_else(|| TemplateError::UnsupportedTemplate(template.to_string()))?
        .trim();

    let body = &after_start[cond_end + 2..];
    let Some((then_part, rest)) = split_tag(body, "else") else {
        return Err(TemplateError::UnsupportedTemplate(template.to_string()));
    };
    let Some((else_part, trailing)) = split_tag(rest, "endif") else {
        return Err(TemplateError::UnsupportedTemplate(template.to_string()));
    };
    if !trailing.trim().is_empty() {
        return Err(TemplateError::UnsupportedTemplate(template.to_string()));
    }

    let branch = if eval_condition(cond, raw_payload, depth + 1)? {
        then_part.trim()
    } else {
        else_part.trim()
    };

    if branch.contains("{{") || branch.contains("{%") {
        evaluate_template_depth(branch, raw_payload, depth + 1)
    } else {
        Ok(parse_scalar_or_string(branch))
    }
}

fn split_tag<'a>(input: &'a str, tag_name: &str) -> Option<(&'a str, &'a str)> {
    let mut search_from = 0usize;
    while let Some(rel) = input[search_from..].find("{%") {
        let start = search_from + rel;
        let after = &input[start + 2..];
        let end = after.find("%}")?;
        let tag_inner = after[..end].trim();
        if tag_inner == tag_name {
            return Some((&input[..start], &after[end + 2..]));
        }
        search_from = start + 2 + end + 2;
    }
    None
}

fn eval_expression(expr: &str, raw_payload: &str, depth: usize) -> Result<Value, TemplateError> {
    check_depth(depth)?;
    // Support inline ternary: `<then_expr> if <cond> else <else_expr>`
    if let Some((then_expr, cond_expr, else_expr)) = split_inline_ternary(expr) {
        return if eval_condition(cond_expr, raw_payload, depth + 1)? {
            eval_expression(then_expr, raw_payload, depth + 1)
        } else {
            eval_expression(else_expr, raw_payload, depth + 1)
        };
    }

    let stages = split_outside_quotes(expr, '|');
    if stages.is_empty() {
        return Err(TemplateError::InvalidExpression(
            "empty expression".to_string(),
        ));
    }

    let mut current = eval_arithmetic_or_term(stages[0].trim(), raw_payload, depth + 1);

    for filter_raw in &stages[1..] {
        let filter = filter_raw.trim();
        // `default(...)` can rescue a missing field or null value.
        if let Some(arg) = parse_filter_call(filter, "default") {
            current = match current {
                Ok(Value::Null) | Err(TemplateError::FieldNotFound(_)) => {
                    Ok(parse_literal(arg.trim()))
                }
                other => other,
            };
            continue;
        }
        let val = current?;
        current = apply_filter(val, filter);
    }

    current
}

fn split_inline_ternary(expr: &str) -> Option<(&str, &str, &str)> {
    let if_pos = find_keyword_outside_quotes(expr, " if ")?;
    let after_if = &expr[if_pos + 4..];
    let else_pos = find_keyword_outside_quotes(after_if, " else ")?;
    Some((
        expr[..if_pos].trim(),
        after_if[..else_pos].trim(),
        after_if[else_pos + 6..].trim(),
    ))
}

fn find_keyword_outside_quotes(s: &str, needle: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    for (i, ch) in s.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 && s[i..].starts_with(needle) => return Some(i),
            _ => {}
        }
    }
    None
}

fn eval_condition(cond: &str, raw_payload: &str, depth: usize) -> Result<bool, TemplateError> {
    check_depth(depth)?;
    let trimmed = cond.trim();
    if let Some(lhs) = trimmed.strip_suffix(" is defined") {
        return Ok(eval_term(lhs.trim(), raw_payload).is_ok());
    }
    if let Some(lhs) = trimmed.strip_suffix(" is not defined") {
        return Ok(eval_term(lhs.trim(), raw_payload).is_err());
    }
    for op in ["==", "!=", ">=", "<=", ">", "<"] {
        if let Some(idx) = find_operator_outside_quotes(trimmed, op) {
            let left = eval_expression(trimmed[..idx].trim(), raw_payload, depth + 1)?;
            let right = eval_expression(trimmed[idx + op.len()..].trim(), raw_payload, depth + 1)?;
            return Ok(compare_values(&left, &right, op));
        }
    }
    // Truthiness fallback
    match eval_expression(trimmed, raw_payload, depth + 1) {
        Ok(Value::Bool(b)) => Ok(b),
        Ok(Value::Null) => Ok(false),
        Ok(Value::Number(n)) => Ok(n.as_f64().is_some_and(|v| v != 0.0)),
        Ok(Value::String(s)) => Ok(!s.is_empty()),
        Ok(Value::Array(a)) => Ok(!a.is_empty()),
        Ok(Value::Object(o)) => Ok(!o.is_empty()),
        Err(TemplateError::FieldNotFound(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

fn compare_values(left: &Value, right: &Value, op: &str) -> bool {
    if let (Some(l), Some(r)) = (value_as_f64(left), value_as_f64(right)) {
        return match op {
            "==" => (l - r).abs() < f64::EPSILON,
            "!=" => (l - r).abs() >= f64::EPSILON,
            ">" => l > r,
            "<" => l < r,
            ">=" => l >= r,
            "<=" => l <= r,
            _ => false,
        };
    }
    match op {
        "==" => value_to_string(left) == value_to_string(right),
        "!=" => value_to_string(left) != value_to_string(right),
        _ => false,
    }
}

fn eval_arithmetic_or_term(
    expr: &str,
    raw_payload: &str,
    depth: usize,
) -> Result<Value, TemplateError> {
    check_depth(depth)?;
    let trimmed = expr.trim();
    if let Some(inner) = strip_matching_parens(trimmed) {
        return eval_arithmetic_or_term(inner, raw_payload, depth + 1);
    }

    // Lowest precedence: `+` and `-` (scanning right-to-left outside quotes/parens).
    if let Some((idx, op)) = find_binary_arith(trimmed, &['+', '-']) {
        let lhs = eval_arithmetic_or_term(&trimmed[..idx], raw_payload, depth + 1)?;
        let rhs = eval_arithmetic_or_term(&trimmed[idx + op.len_utf8()..], raw_payload, depth + 1)?;
        let l = value_as_f64(&lhs).ok_or_else(|| {
            TemplateError::InvalidExpression(format!("non-numeric left operand in '{trimmed}'"))
        })?;
        let r = value_as_f64(&rhs).ok_or_else(|| {
            TemplateError::InvalidExpression(format!("non-numeric right operand in '{trimmed}'"))
        })?;
        let res = if op == '+' { l + r } else { l - r };
        return number_to_json(res);
    }

    // Higher precedence: `*` and `/`.
    if let Some((idx, op)) = find_binary_arith(trimmed, &['*', '/']) {
        let lhs = eval_arithmetic_or_term(&trimmed[..idx], raw_payload, depth + 1)?;
        let rhs = eval_arithmetic_or_term(&trimmed[idx + op.len_utf8()..], raw_payload, depth + 1)?;
        let l = value_as_f64(&lhs).ok_or_else(|| {
            TemplateError::InvalidExpression(format!("non-numeric left operand in '{trimmed}'"))
        })?;
        let r = value_as_f64(&rhs).ok_or_else(|| {
            TemplateError::InvalidExpression(format!("non-numeric right operand in '{trimmed}'"))
        })?;
        let res = if op == '*' {
            l * r
        } else {
            if r == 0.0 {
                return Err(TemplateError::InvalidExpression(
                    "division by zero".to_string(),
                ));
            }
            l / r
        };
        return number_to_json(res);
    }

    eval_term(trimmed, raw_payload)
}

fn strip_matching_parens(s: &str) -> Option<&str> {
    if s.len() < 2 || !s.starts_with('(') || !s.ends_with(')') {
        return None;
    }
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && idx + ch.len_utf8() < s.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    if depth == 0 {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

fn find_binary_arith(s: &str, ops: &[char]) -> Option<(usize, char)> {
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let mut found = None;

    for (i, ch) in s.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            c if depth == 0 && ops.contains(&c) => {
                let prev_non_ws = s[..i].chars().rev().find(|p| !p.is_whitespace());
                let is_unary = matches!(prev_non_ws, None | Some('+' | '-' | '*' | '/' | '(' | '['));
                if !is_unary {
                    found = Some((i, c));
                }
            }
            _ => {}
        }
    }
    found
}

fn eval_term(term: &str, raw_payload: &str) -> Result<Value, TemplateError> {
    let t = term.trim();
    if t == "value" {
        return Ok(Value::String(raw_payload.to_string()));
    }
    if t == "value_json" {
        return serde_json::from_str(raw_payload)
            .map_err(|e| TemplateError::InvalidJson(e.to_string()));
    }
    if let Some(rest) = t.strip_prefix("value_json") {
        let json: Value = serde_json::from_str(raw_payload)
            .map_err(|e| TemplateError::InvalidJson(e.to_string()))?;
        return extract_json_path(&json, rest);
    }

    // Check quoted string literal safely (requires len >= 2 so `"'"` never panics).
    if let Some(unquoted) = strip_matching_quotes(t) {
        return Ok(Value::String(unquoted.to_string()));
    }
    if t.eq_ignore_ascii_case("true") {
        return Ok(Value::Bool(true));
    }
    if t.eq_ignore_ascii_case("false") {
        return Ok(Value::Bool(false));
    }
    if t.eq_ignore_ascii_case("none") || t.eq_ignore_ascii_case("null") {
        return Ok(Value::Null);
    }
    if let Ok(i) = t.parse::<i64>() {
        return Ok(Value::Number(i.into()));
    }
    if let Ok(f) = t.parse::<f64>() {
        return number_to_json(f);
    }

    Err(TemplateError::UnsupportedTemplate(t.to_string()))
}

fn extract_json_path(root: &Value, mut rest: &str) -> Result<Value, TemplateError> {
    let mut current = root;
    let mut steps = 0usize;
    while !rest.is_empty() {
        steps += 1;
        if steps > MAX_TEMPLATE_DEPTH * 2 {
            return Err(TemplateError::LimitExceeded(
                "JSON path segment depth exceeded".to_string(),
            ));
        }
        if let Some(after_dot) = rest.strip_prefix('.') {
            // Support `.get('key', 'default')` helper commonly seen in HA templates.
            if let Some(call) = after_dot.strip_prefix("get(") {
                let close = call.find(')').ok_or_else(|| {
                    TemplateError::InvalidExpression("unclosed .get(...) call".to_string())
                })?;
                let args = split_outside_quotes(&call[..close], ',');
                if args.is_empty() || args.len() > 2 {
                    return Err(TemplateError::InvalidExpression(
                        ".get() expects 1 or 2 arguments".to_string(),
                    ));
                }
                let key = unquote(args[0].trim());
                if let Some(found) = current.get(&key) {
                    current = found;
                    rest = &call[close + 1..];
                    continue;
                } else if args.len() == 2 {
                    return Ok(parse_literal(args[1].trim()));
                } else {
                    return Err(TemplateError::FieldNotFound(key));
                }
            }

            let seg_len = after_dot.find(['.', '[']).unwrap_or(after_dot.len());
            let key = &after_dot[..seg_len];
            if key.is_empty() {
                return Err(TemplateError::InvalidExpression(
                    "empty path segment after '.'".to_string(),
                ));
            }
            current = current
                .get(key)
                .ok_or_else(|| TemplateError::FieldNotFound(key.to_string()))?;
            rest = &after_dot[seg_len..];
        } else if let Some(after_bracket) = rest.strip_prefix('[') {
            let close = after_bracket.find(']').ok_or_else(|| {
                TemplateError::InvalidExpression("unclosed '[' accessor".to_string())
            })?;
            let inner = after_bracket[..close].trim();
            if let Some(key) = strip_matching_quotes(inner) {
                current = current
                    .get(key)
                    .ok_or_else(|| TemplateError::FieldNotFound(key.to_string()))?;
            } else if let Ok(idx) = inner.parse::<usize>() {
                current = current
                    .get(idx)
                    .ok_or_else(|| TemplateError::FieldNotFound(format!("[{idx}]")))?;
            } else {
                return Err(TemplateError::InvalidExpression(format!(
                    "invalid bracket key '{inner}'"
                )));
            }
            rest = &after_bracket[close + 1..];
        } else {
            return Err(TemplateError::UnsupportedTemplate(rest.to_string()));
        }
    }
    Ok(current.clone())
}

fn apply_filter(val: Value, filter: &str) -> Result<Value, TemplateError> {
    if filter == "float" {
        let f = value_as_f64(&val).ok_or_else(|| {
            TemplateError::InvalidExpression(format!("cannot convert '{val}' to float"))
        })?;
        return number_to_json(f);
    }
    if let Some(arg) = parse_filter_call(filter, "float") {
        let fallback = arg.trim().parse::<f64>().unwrap_or(0.0);
        let f = value_as_f64(&val).unwrap_or(fallback);
        return number_to_json(f);
    }
    if filter == "int" {
        let i = value_as_f64(&val)
            .map(|f| f.trunc() as i64)
            .ok_or_else(|| {
                TemplateError::InvalidExpression(format!("cannot convert '{val}' to int"))
            })?;
        return Ok(Value::Number(i.into()));
    }
    if let Some(arg) = parse_filter_call(filter, "int") {
        let fallback = arg.trim().parse::<i64>().unwrap_or(0);
        let i = value_as_f64(&val)
            .map(|f| f.trunc() as i64)
            .unwrap_or(fallback);
        return Ok(Value::Number(i.into()));
    }
    if filter == "round" {
        let f = value_as_f64(&val)
            .ok_or_else(|| TemplateError::InvalidExpression(format!("cannot round '{val}'")))?;
        return number_to_json(f.round());
    }
    if let Some(arg) = parse_filter_call(filter, "round") {
        let digits: i32 = arg.trim().parse().unwrap_or(0);
        let f = value_as_f64(&val)
            .ok_or_else(|| TemplateError::InvalidExpression(format!("cannot round '{val}'")))?;
        let factor = 10_f64.powi(digits.clamp(0, 12));
        return number_to_json((f * factor).round() / factor);
    }
    if let Some(arg) = parse_filter_call(filter, "multiply") {
        let mult: f64 = arg.trim().parse().map_err(|_| {
            TemplateError::InvalidExpression(format!("invalid multiply argument '{arg}'"))
        })?;
        let f = value_as_f64(&val)
            .ok_or_else(|| TemplateError::InvalidExpression(format!("cannot multiply '{val}'")))?;
        return number_to_json(f * mult);
    }
    if filter == "abs" {
        let f = value_as_f64(&val)
            .ok_or_else(|| TemplateError::InvalidExpression(format!("cannot abs '{val}'")))?;
        return number_to_json(f.abs());
    }
    if filter == "lower" {
        return Ok(Value::String(value_to_string(&val).to_lowercase()));
    }
    if filter == "upper" {
        return Ok(Value::String(value_to_string(&val).to_uppercase()));
    }
    if filter == "trim" {
        return Ok(Value::String(value_to_string(&val).trim().to_string()));
    }
    if filter == "string" {
        return Ok(Value::String(value_to_string(&val)));
    }
    if filter == "bool" {
        let b = match &val {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_f64().is_some_and(|v| v != 0.0),
            Value::String(s) => matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "on" | "yes"
            ),
            _ => false,
        };
        return Ok(Value::Bool(b));
    }

    Err(TemplateError::UnsupportedTemplate(format!(
        "unsupported filter '{filter}'"
    )))
}

fn parse_filter_call<'a>(filter: &'a str, name: &str) -> Option<&'a str> {
    let rest = filter.strip_prefix(name)?;
    let inner = rest.strip_prefix('(')?.strip_suffix(')')?;
    Some(inner)
}

fn split_outside_quotes(input: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let mut start = 0usize;

    for (idx, ch) in input.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            c if c == sep && depth == 0 => {
                parts.push(&input[start..idx]);
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn find_operator_outside_quotes(input: &str, op: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    for (i, ch) in input.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 && input[i..].starts_with(op) => return Some(i),
            _ => {}
        }
    }
    None
}

fn strip_matching_quotes(s: &str) -> Option<&str> {
    if s.len() < 2 {
        return None;
    }
    if (s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')) {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

fn unquote(s: &str) -> String {
    strip_matching_quotes(s).unwrap_or(s).to_string()
}

fn parse_literal(s: &str) -> Value {
    if let Some(unquoted) = strip_matching_quotes(s) {
        return Value::String(unquoted.to_string());
    }
    parse_scalar_or_string(s)
}

fn parse_scalar_or_string(s: &str) -> Value {
    if s.eq_ignore_ascii_case("true") {
        return Value::Bool(true);
    }
    if s.eq_ignore_ascii_case("false") {
        return Value::Bool(false);
    }
    if let Ok(i) = s.parse::<i64>() {
        return Value::Number(i.into());
    }
    if let Ok(f) = s.parse::<f64>() {
        if let Some(n) = serde_json::Number::from_f64(f) {
            return Value::Number(n);
        }
    }
    Value::String(s.to_string())
}

fn value_as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn number_to_json(f: f64) -> Result<Value, TemplateError> {
    if !f.is_finite() {
        return Err(TemplateError::InvalidExpression(
            "non-finite numeric result".to_string(),
        ));
    }
    if f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
        return Ok(Value::Number((f as i64).into()));
    }
    serde_json::Number::from_f64(f)
        .map(Value::Number)
        .ok_or_else(|| TemplateError::InvalidExpression("cannot represent float".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_nested_json_and_bracket_paths() {
        let payload = r#"{"ENERGY":{"Power":42.567},"battery":87,"items":[{"name":"ok"}]}"#;
        assert_eq!(
            evaluate_value_template("{{ value_json.ENERGY.Power | round(1) }}", payload).unwrap(),
            json!(42.6)
        );
        assert_eq!(
            evaluate_value_template("{{ value_json['battery'] }}", payload).unwrap(),
            json!(87)
        );
        assert_eq!(
            evaluate_value_template("{{ value_json.items[0].name | upper }}", payload).unwrap(),
            json!("OK")
        );
    }

    #[test]
    fn supports_arithmetic_default_and_conditionals() {
        let payload = r#"{"voltage_mv":3300,"state":1}"#;
        assert_eq!(
            evaluate_value_template("{{ (value_json.voltage_mv / 1000) | round(1) }}", payload)
                .unwrap(),
            json!(3.3)
        );
        assert_eq!(
            evaluate_value_template("{{ value_json.missing | default('unknown') }}", payload)
                .unwrap(),
            json!("unknown")
        );
        assert_eq!(
            evaluate_value_template("{{ 'ON' if value_json.state == 1 else 'OFF' }}", payload)
                .unwrap(),
            json!("ON")
        );
        assert_eq!(
            evaluate_value_template(
                "{% if value_json.state == 1 %}LOCKED{% else %}UNLOCKED{% endif %}",
                payload
            )
            .unwrap(),
            json!("LOCKED")
        );
    }

    #[test]
    fn rejects_unsupported_arbitrary_jinja_loops() {
        let err = evaluate_value_template("{% for x in value_json %}{{ x }}{% endfor %}", "[]")
            .unwrap_err();
        assert!(matches!(err, TemplateError::UnsupportedTemplate(_)));
    }

    #[test]
    fn never_panics_on_single_quote_non_ascii_or_deep_templates() {
        // Fable 5.2 regression: single quote literal / bracket / default must return Err, never panic.
        assert!(evaluate_value_template("{{ ' }}", "{}").is_err());
        assert!(evaluate_value_template("{{ \" }}", "{}").is_err());
        assert!(evaluate_value_template("{{ value_json['] }}", "{}").is_err());
        assert!(evaluate_value_template("{{ value_json.get(') }}", "{}").is_err());
        assert_eq!(
            evaluate_value_template("{{ value_json.missing | default(') }}", "{}").unwrap(),
            json!("'")
        );

        // Non-ASCII UTF-8 characters inside templates and conditions must never panic.
        let utf8_payload = r#"{"label":"°C 🌡️ café","temp":22}"#;
        assert_eq!(
            evaluate_value_template(
                "{{ '🔥' if value_json.label == '°C 🌡️ café' else '❄️' }}",
                utf8_payload
            )
            .unwrap(),
            json!("🔥")
        );
        assert!(evaluate_value_template("{{ 🌡️ + 1 }}", utf8_payload).is_err());

        // Length cap & recursion depth cap.
        let huge = format!("{{{{ {} }}}}", "a".repeat(MAX_TEMPLATE_LEN + 10));
        assert!(matches!(
            evaluate_value_template(&huge, "{}"),
            Err(TemplateError::LimitExceeded(_))
        ));

        let deep = format!(
            "{{{{ {}1{} }}}}",
            "(".repeat(MAX_TEMPLATE_DEPTH + 5),
            ")".repeat(MAX_TEMPLATE_DEPTH + 5)
        );
        assert!(matches!(
            evaluate_value_template(&deep, "{}"),
            Err(TemplateError::LimitExceeded(_))
        ));
    }
}

/// Largest rendered command payload, in bytes.
pub const MAX_RENDERED_LEN: usize = 4096;

/// Renders a Home Assistant MQTT *command* template (`command_template`,
/// `command_on_template`, `rgb_command_template`) with the variables in `vars`.
///
/// The declarative subset a device's discovery payload uses for commands:
/// - `{{ name }}` with the filters `d` / `default(x)`, `int`, `float`, `round(n)`, `string`,
///   `lower`, `upper`; string and number literals;
/// - `{% if name is defined %}`, `{% if name is not defined %}`, `{% if name %}`,
///   `{% if name == 'x' %}` / `!=`, with `{% else %}` and `{% endif %}`, nested;
/// - Jinja's whitespace control (`{%-`, `-%}`, `{{-`, `-}}`).
///
/// Anything else (loops, calls, attribute access on objects) is refused, so a hostile payload
/// can never run code.
pub fn render_command_template(
    template: &str,
    vars: &serde_json::Map<String, Value>,
) -> Result<String, TemplateError> {
    if template.len() > MAX_TEMPLATE_LEN {
        return Err(TemplateError::LimitExceeded(format!(
            "template length {} exceeds max {MAX_TEMPLATE_LEN}",
            template.len()
        )));
    }
    let tokens = tokenize_command_template(template)?;
    let mut out = String::new();
    // Each frame: (this branch is emitting, some branch of this `if` already matched).
    let mut stack: Vec<(bool, bool)> = Vec::new();
    let emitting = |stack: &[(bool, bool)]| stack.iter().all(|(on, _)| *on);
    for token in tokens {
        match token {
            RenderToken::Text(text) => {
                if emitting(&stack) {
                    out.push_str(&text);
                }
            }
            RenderToken::Expr(expr) => {
                if emitting(&stack) {
                    let value = render_expr(&expr, vars)?;
                    out.push_str(&render_value_text(&value));
                }
            }
            RenderToken::Tag(tag) => {
                let tag = tag.trim();
                if let Some(cond) = tag.strip_prefix("if ") {
                    if stack.len() >= MAX_TEMPLATE_DEPTH {
                        return Err(TemplateError::LimitExceeded(
                            "if blocks nested too deeply".to_string(),
                        ));
                    }
                    let taken = render_condition(cond, vars)?;
                    stack.push((taken, taken));
                } else if let Some(cond) = tag.strip_prefix("elif ") {
                    let taken = render_condition(cond, vars)?;
                    let frame = stack.last_mut().ok_or_else(|| {
                        TemplateError::InvalidExpression("elif without if".to_string())
                    })?;
                    let now = !frame.1 && taken;
                    frame.0 = now;
                    frame.1 |= now;
                } else if tag == "else" {
                    let frame = stack.last_mut().ok_or_else(|| {
                        TemplateError::InvalidExpression("else without if".to_string())
                    })?;
                    frame.0 = !frame.1;
                    frame.1 = true;
                } else if tag == "endif" {
                    stack.pop().ok_or_else(|| {
                        TemplateError::InvalidExpression("endif without if".to_string())
                    })?;
                } else {
                    return Err(TemplateError::UnsupportedTemplate(format!(
                        "unsupported tag '{tag}'"
                    )));
                }
            }
        }
        if out.len() > MAX_RENDERED_LEN {
            return Err(TemplateError::LimitExceeded(format!(
                "rendered payload exceeds {MAX_RENDERED_LEN} bytes"
            )));
        }
    }
    if !stack.is_empty() {
        return Err(TemplateError::InvalidExpression(
            "if without endif".to_string(),
        ));
    }
    Ok(out)
}

enum RenderToken {
    Text(String),
    Expr(String),
    Tag(String),
}

fn tokenize_command_template(template: &str) -> Result<Vec<RenderToken>, TemplateError> {
    let mut tokens = Vec::new();
    let mut rest = template;
    let mut trim_next_leading = false;
    while !rest.is_empty() {
        let next = [rest.find("{{"), rest.find("{%")]
            .into_iter()
            .flatten()
            .min();
        let Some(start) = next else {
            let text = if trim_next_leading { rest.trim_start() } else { rest };
            tokens.push(RenderToken::Text(text.to_string()));
            break;
        };
        let mut text = &rest[..start];
        if trim_next_leading {
            text = text.trim_start();
        }
        let is_expr = rest[start..].starts_with("{{");
        let close = if is_expr { "}}" } else { "%}" };
        let body_start = start + 2;
        let end = rest[body_start..]
            .find(close)
            .map(|i| body_start + i)
            .ok_or_else(|| TemplateError::InvalidExpression("unclosed template block".into()))?;
        let mut body = &rest[body_start..end];
        if let Some(stripped) = body.strip_prefix('-') {
            text = text.trim_end();
            body = stripped;
        }
        trim_next_leading = false;
        if let Some(stripped) = body.strip_suffix('-') {
            trim_next_leading = true;
            body = stripped;
        }
        if !text.is_empty() {
            tokens.push(RenderToken::Text(text.to_string()));
        }
        let body = body.trim().to_string();
        tokens.push(if is_expr {
            RenderToken::Expr(body)
        } else {
            RenderToken::Tag(body)
        });
        rest = &rest[end + 2..];
    }
    Ok(tokens)
}

fn render_condition(
    cond: &str,
    vars: &serde_json::Map<String, Value>,
) -> Result<bool, TemplateError> {
    let cond = cond.trim();
    if let Some(name) = cond.strip_suffix(" is not defined") {
        return Ok(!vars.contains_key(render_ident(name)?));
    }
    if let Some(name) = cond.strip_suffix(" is defined") {
        return Ok(vars.contains_key(render_ident(name)?));
    }
    for (op, equal) in [("==", true), ("!=", false)] {
        if let Some((left, right)) = cond.split_once(op) {
            let left = render_operand(left.trim(), vars)?;
            let right = render_operand(right.trim(), vars)?;
            let same = render_value_text(&left) == render_value_text(&right);
            return Ok(same == equal);
        }
    }
    let value = vars.get(render_ident(cond)?).cloned().unwrap_or(Value::Null);
    Ok(match value {
        Value::Null => false,
        Value::Bool(b) => b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    })
}

fn render_ident(raw: &str) -> Result<&str, TemplateError> {
    let raw = raw.trim();
    let valid = !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !raw.starts_with(|c: char| c.is_ascii_digit());
    if valid {
        Ok(raw)
    } else {
        Err(TemplateError::UnsupportedTemplate(format!(
            "unsupported name '{raw}'"
        )))
    }
}

fn render_operand(
    raw: &str,
    vars: &serde_json::Map<String, Value>,
) -> Result<Value, TemplateError> {
    let raw = raw.trim();
    if raw.len() >= 2
        && ((raw.starts_with('\'') && raw.ends_with('\''))
            || (raw.starts_with('"') && raw.ends_with('"')))
    {
        return Ok(Value::String(raw[1..raw.len() - 1].to_string()));
    }
    if let Ok(n) = raw.parse::<i64>() {
        return Ok(Value::from(n));
    }
    if let Ok(f) = raw.parse::<f64>() {
        if f.is_finite() {
            return Ok(Value::from(f));
        }
    }
    let name = render_ident(raw)?;
    vars.get(name)
        .cloned()
        .ok_or_else(|| TemplateError::FieldNotFound(name.to_string()))
}

fn render_expr(expr: &str, vars: &serde_json::Map<String, Value>) -> Result<Value, TemplateError> {
    let mut parts = expr.split('|');
    let head = parts.next().unwrap_or_default().trim();
    let filters: Vec<&str> = parts.map(str::trim).collect();
    let mut value = match render_operand(head, vars) {
        Ok(v) => Some(v),
        Err(TemplateError::FieldNotFound(_)) => None,
        Err(err) => return Err(err),
    };
    for filter in filters {
        let (name, arg) = match filter.split_once('(') {
            Some((name, rest)) => (
                name.trim(),
                Some(
                    rest.strip_suffix(')')
                        .ok_or_else(|| {
                            TemplateError::InvalidExpression(format!("bad filter '{filter}'"))
                        })?
                        .trim(),
                ),
            ),
            None => (filter, None),
        };
        value = match name {
            "d" | "default" => match value {
                Some(v) => Some(v),
                None => Some(match arg {
                    Some(a) if !a.is_empty() => render_operand(a, vars)?,
                    _ => Value::String(String::new()),
                }),
            },
            "int" => value.map(|v| {
                render_number(&v)
                    .map(|f| Value::from(f.trunc() as i64))
                    .unwrap_or(Value::from(0))
            }),
            "float" => value.map(|v| render_number(&v).map(Value::from).unwrap_or(Value::from(0.0))),
            "round" => {
                let digits = arg
                    .and_then(|a| a.parse::<i32>().ok())
                    .unwrap_or(0)
                    .clamp(0, 10);
                value.map(|v| match render_number(&v) {
                    Some(f) => {
                        let factor = 10f64.powi(digits);
                        Value::from((f * factor).round() / factor)
                    }
                    None => v,
                })
            }
            "string" => value.map(|v| Value::String(render_value_text(&v))),
            "lower" => value.map(|v| Value::String(render_value_text(&v).to_lowercase())),
            "upper" => value.map(|v| Value::String(render_value_text(&v).to_uppercase())),
            other => {
                return Err(TemplateError::UnsupportedTemplate(format!(
                    "unsupported filter '{other}'"
                )))
            }
        };
    }
    value.ok_or_else(|| TemplateError::FieldNotFound(head.to_string()))
}

fn render_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
    .filter(|f: &f64| f.is_finite())
}

/// The text a value renders as: integers without a fraction, Jinja's `True` / `False`.
fn render_value_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Null => "None".to_string(),
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 1e15 && n.is_f64() => {
                format!("{}", f as i64)
            }
            _ => n.to_string(),
        },
        other => other.to_string(),
    }
}

#[cfg(test)]
mod render_tests {
    use super::*;
    use serde_json::json;

    fn vars(v: Value) -> serde_json::Map<String, Value> {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn renders_variables_defaults_and_numbers() {
        let v = vars(json!({"value": 3, "action": "ARM_AWAY", "brightness": 127.0}));
        assert_eq!(render_command_template("{{ value }}", &v).unwrap(), "3");
        assert_eq!(
            render_command_template(r#"{"action":"{{ action }}","code":"{{ code | d }}"}"#, &v)
                .unwrap(),
            r#"{"action":"ARM_AWAY","code":""}"#
        );
        assert_eq!(render_command_template("{{ brightness }}", &v).unwrap(), "127");
        assert_eq!(
            render_command_template("{{ brightness | int }}", &v).unwrap(),
            "127"
        );
        assert_eq!(
            render_command_template("{{ missing | default('x') }}", &v).unwrap(),
            "x"
        );
        assert!(render_command_template("{{ missing }}", &v).is_err());
    }

    #[test]
    fn renders_if_blocks_with_whitespace_control() {
        let tpl = "on,{%- if brightness is defined -%}{{ brightness }}{%- else -%}none{%- endif -%},{{ red | d }}-{{ green | d }}";
        let with = vars(json!({"brightness": 50, "red": 1, "green": 2}));
        assert_eq!(render_command_template(tpl, &with).unwrap(), "on,50,1-2");
        let without = vars(json!({}));
        assert_eq!(render_command_template(tpl, &without).unwrap(), "on,none,-");
        let eq = "{% if state == 'on' %}1{% elif state == 'off' %}0{% else %}?{% endif %}";
        assert_eq!(render_command_template(eq, &vars(json!({"state":"off"}))).unwrap(), "0");
    }

    #[test]
    fn refuses_anything_that_is_not_declarative() {
        let v = vars(json!({"value": 1}));
        assert!(render_command_template("{% for x in y %}{% endfor %}", &v).is_err());
        assert!(render_command_template("{{ value.__class__ }}", &v).is_err());
        assert!(render_command_template("{{ value | attr('x') }}", &v).is_err());
        assert!(render_command_template("{% if value %}", &v).is_err());
        assert!(render_command_template("{{ value", &v).is_err());
        let long = "x".repeat(MAX_TEMPLATE_LEN + 1);
        assert!(render_command_template(&long, &v).is_err());
    }
}