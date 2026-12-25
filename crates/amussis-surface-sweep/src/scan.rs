// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

//! Reads names out of Rust source with the `syn` parser.
//!
//! Source the parser refuses, or a form it hands back unread, is an error:
//! a declaration this module cannot name must not pass as one that is absent.

use std::collections::BTreeSet;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use syn::ext::IdentExt;
use syn::{Field, ForeignItem, Ident, ImplItem, Item, TraitItem, Visibility};

use crate::SweepError;

/// Maximum physical lines per file, blank lines and comments included.
const LINE_BOUND: usize = 4096;

/// Maximum inline modules per file, the file itself included.
const MODULE_BOUND: usize = 256;

/// Maximum tokens per file, a bracketed group counting as one beside its content.
const TOKEN_BOUND: usize = 1 << 18;

/// Maximum depth of brackets, each of which the parser enters by recursion.
const DEPTH_BOUND: usize = 128;

/// A form the parser returned as bare tokens.
struct Unread;

/// Builds the error for source the parser refuses or a form it does not name.
fn unsupported(path: &Path, reason: impl std::fmt::Display) -> SweepError {
    SweepError::Unsupported(path.to_path_buf(), reason.to_string())
}

/// Builds the error for a file past one of its bounds.
fn exceeded(path: &Path, unit: &'static str, limit: usize) -> SweepError {
    SweepError::BoundExceeded(path.to_path_buf(), unit, limit)
}

/// Refuses a file longer than the line bound.
fn within_line_bound(path: &Path, body: &str) -> Result<(), SweepError> {
    if body.lines().nth(LINE_BOUND).is_some() {
        return Err(exceeded(path, "lines", LINE_BOUND));
    }
    Ok(())
}

/// Splits the file into tokens, held to every bound on one file.
fn tokens(path: &Path, body: &str) -> Result<TokenStream, SweepError> {
    within_line_bound(path, body)?;
    let tokens: TokenStream = body.parse().map_err(|error| unsupported(path, error))?;
    each_group(path, tokens.clone(), |_| {})?;
    Ok(tokens)
}

/// Hands `visit` the tokens of every bracketed group, the outermost first.
fn each_group(
    path: &Path,
    tokens: TokenStream,
    mut visit: impl FnMut(&[TokenTree]),
) -> Result<(), SweepError> {
    let mut seen = 0usize;
    let mut open = vec![(0usize, tokens)];
    // One step per group, one for the file and one to find nothing left.
    for _ in 0..TOKEN_BOUND.saturating_add(2) {
        let Some((depth, stream)) = open.pop() else {
            return Ok(());
        };
        let level: Vec<TokenTree> = stream.into_iter().collect();
        seen = seen.saturating_add(level.len());
        if seen > TOKEN_BOUND {
            break;
        }
        visit(&level);
        for token in level {
            let TokenTree::Group(group) = token else {
                continue;
            };
            if depth >= DEPTH_BOUND {
                return Err(exceeded(path, "nested brackets", DEPTH_BOUND));
            }
            open.push((depth.saturating_add(1), group.stream()));
        }
    }
    Err(exceeded(path, "tokens", TOKEN_BOUND))
}

/// Collects every identifier of the file, those in macro calls included.
/// Comments, literals and lifetimes are no identifiers.
pub(super) fn identifiers(
    path: &Path,
    body: &str,
    found: &mut BTreeSet<String>,
) -> Result<(), SweepError> {
    each_group(path, tokens(path, body)?, |level| {
        let mut before = None;
        for token in level {
            match token {
                TokenTree::Ident(name) if !is_punct(before, '\'') && !is_doc(name, level) => {
                    insert(found, name);
                }
                _ => {}
            }
            before = Some(token);
        }
    })
}

/// Returns whether `token` is the punctuation `sign`.
fn is_punct(token: Option<&TokenTree>, sign: char) -> bool {
    matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == sign)
}

/// Returns whether `name` is the `doc` of `doc = "text"`, which is what a
/// documentation comment becomes.
fn is_doc(name: &Ident, level: &[TokenTree]) -> bool {
    *name == "doc"
        && matches!(level, [TokenTree::Ident(_), sign, TokenTree::Literal(_)] if is_punct(Some(sign), '='))
}

/// Collects the names the file declares as `pub`, in its inline modules too.
///
/// Variants of a public enum and items of a public trait carry no `pub` of
/// their own and count as well, as does an exported macro. A re-export names
/// an item declared elsewhere and a module is a namespace, so neither counts.
/// A `pub` field counts whether or not its struct is public.
///
/// Macros are not expanded. A name that stands behind `pub` in a macro body or
/// a macro call is read there, and one the macro takes as an argument is not.
/// A public enum or trait in there is refused: its members carry no `pub`.
pub(super) fn declarations(
    path: &Path,
    body: &str,
    names: &mut BTreeSet<String>,
) -> Result<(), SweepError> {
    let mut macros = Vec::new();
    tokens(path, body)?;
    let file = syn::parse_file(body).map_err(|error| unsupported(path, error))?;
    let mut modules = vec![file.items];
    for _ in 0..MODULE_BOUND {
        let Some(items) = modules.pop() else { break };
        for item in items {
            if let Item::Mod(module) = item {
                modules.extend(module.content.map(|(_, inner)| inner));
            } else {
                declare_item(&item, names, &mut macros)
                    .map_err(|Unread| unsupported(path, "an item the parser does not name"))?;
            }
        }
    }
    if !modules.is_empty() {
        return Err(exceeded(path, "inline modules", MODULE_BOUND));
    }
    for content in macros {
        let mut unread = false;
        each_group(path, content, |level| {
            unread |= !names_behind_pub(level, names);
        })?;
        if unread {
            return Err(unsupported(path, "a public enum or trait in a macro"));
        }
    }
    Ok(())
}

/// Collects every name a `pub` stands in front of, at one level of brackets.
/// Returns `false` if one is an enum or a trait, whose members need a parser.
fn names_behind_pub(level: &[TokenTree], names: &mut BTreeSet<String>) -> bool {
    let mut complete = true;
    for (at, token) in level.iter().enumerate() {
        let is_pub = matches!(token, TokenTree::Ident(word) if word == "pub");
        let rest = level.get(at.saturating_add(1)..).unwrap_or_default();
        if !is_pub {
            continue;
        }
        complete &= !opens_members(rest);
        if let Some(name) = name_after_pub(rest) {
            insert(names, name);
        }
    }
    complete
}

/// Returns whether `tokens` start an enum or a trait.
fn opens_members(tokens: &[TokenTree]) -> bool {
    let keyword = tokens
        .iter()
        .find(|token| !matches!(token, TokenTree::Ident(word) if word == "unsafe"));
    matches!(keyword, Some(TokenTree::Ident(word)) if word == "enum" || word == "trait")
}

/// Returns the name a `pub` in front of `tokens` makes public, if the tokens
/// hold one. In a macro body there may be none: `pub struct $name`.
fn name_after_pub(tokens: &[TokenTree]) -> Option<&Ident> {
    let mut introduced = false;
    for (at, token) in tokens.iter().enumerate() {
        let word = match token {
            TokenTree::Ident(word) => word,
            // The ABI of an `extern "C" fn`.
            TokenTree::Literal(_) => continue,
            TokenTree::Group(_) | TokenTree::Punct(_) => return None,
        };
        let next = tokens.get(at.saturating_add(1)..).unwrap_or_default();
        if !introduced && is_punct(next.first(), ':') && !is_punct(next.get(1), ':') {
            return Some(word);
        }
        match word.to_string().as_str() {
            "async" | "extern" | "mut" | "ref" | "safe" | "unsafe" => {}
            "const" | "enum" | "fn" | "static" | "struct" | "trait" | "type" | "union" => {
                introduced = true;
            }
            _ => return introduced.then_some(word),
        }
    }
    None
}

/// Adds a name, without `r#` where the bare word is the same name.
///
/// A keyword keeps its `r#`: the word alone is syntax, so a `match` in a test
/// is no reference to an item called `r#match`.
fn insert(names: &mut BTreeSet<String>, name: &Ident) {
    let bare = name.unraw().to_string();
    let is_name = *name == bare || syn::parse_str::<Ident>(&bare).is_ok();
    names.insert(if is_name { bare } else { name.to_string() });
}

/// Adds `name` if `vis` makes it public.
fn declare(names: &mut BTreeSet<String>, vis: &Visibility, name: &Ident) {
    if matches!(vis, Visibility::Public(_)) {
        insert(names, name);
    }
}

/// Adds the public named fields of a struct or union.
fn declare_fields<'a>(names: &mut BTreeSet<String>, fields: impl IntoIterator<Item = &'a Field>) {
    for field in fields {
        if let Some(name) = &field.ident {
            declare(names, &field.vis, name);
        }
    }
}

/// Adds the public names one item declares, or reports it unread.
fn declare_item(
    item: &Item,
    names: &mut BTreeSet<String>,
    macros: &mut Vec<TokenStream>,
) -> Result<(), Unread> {
    match item {
        Item::Const(item) => declare(names, &item.vis, &item.ident),
        Item::Fn(item) => declare(names, &item.vis, &item.sig.ident),
        Item::Static(item) => declare(names, &item.vis, &item.ident),
        Item::TraitAlias(item) => declare(names, &item.vis, &item.ident),
        Item::Type(item) => declare(names, &item.vis, &item.ident),
        Item::Struct(item) => {
            declare(names, &item.vis, &item.ident);
            declare_fields(names, &item.fields);
        }
        Item::Union(item) => {
            declare(names, &item.vis, &item.ident);
            declare_fields(names, &item.fields.named);
        }
        Item::ExternCrate(_) | Item::Use(_) => {}
        _ => return declare_members(item, names, macros),
    }
    Ok(())
}

/// Handles the items whose members are names of their own.
fn declare_members(
    item: &Item,
    names: &mut BTreeSet<String>,
    macros: &mut Vec<TokenStream>,
) -> Result<(), Unread> {
    match item {
        Item::Enum(item) => {
            if matches!(item.vis, Visibility::Public(_)) {
                insert(names, &item.ident);
                item.variants.iter().for_each(|it| insert(names, &it.ident));
            }
            Ok(())
        }
        Item::Trait(item) => {
            if !matches!(item.vis, Visibility::Public(_)) {
                return Ok(());
            }
            insert(names, &item.ident);
            item.items
                .iter()
                .try_for_each(|it| trait_item(it, names, macros))
        }
        // The methods of a trait implementation are names of the trait.
        Item::Impl(item) if item.trait_.is_some() => Ok(()),
        Item::Impl(item) => item
            .items
            .iter()
            .try_for_each(|it| impl_item(it, names, macros)),
        Item::ForeignMod(item) => item
            .items
            .iter()
            .try_for_each(|it| foreign_item(it, names, macros)),
        Item::Macro(item) => {
            let exported = item
                .attrs
                .iter()
                .any(|it| it.path().is_ident("macro_export"));
            if let (true, Some(name)) = (exported, &item.ident) {
                insert(names, name);
            }
            macros.push(item.mac.tokens.clone());
            Ok(())
        }
        _ => Err(Unread),
    }
}

/// Adds the name of one item of a public trait.
fn trait_item(
    item: &TraitItem,
    names: &mut BTreeSet<String>,
    macros: &mut Vec<TokenStream>,
) -> Result<(), Unread> {
    match item {
        TraitItem::Const(item) => insert(names, &item.ident),
        TraitItem::Fn(item) => insert(names, &item.sig.ident),
        TraitItem::Type(item) => insert(names, &item.ident),
        TraitItem::Macro(item) => macros.push(item.mac.tokens.clone()),
        _ => return Err(Unread),
    }
    Ok(())
}

/// Adds the name of one public item of an inherent impl block.
fn impl_item(
    item: &ImplItem,
    names: &mut BTreeSet<String>,
    macros: &mut Vec<TokenStream>,
) -> Result<(), Unread> {
    match item {
        ImplItem::Const(item) => declare(names, &item.vis, &item.ident),
        ImplItem::Fn(item) => declare(names, &item.vis, &item.sig.ident),
        ImplItem::Type(item) => declare(names, &item.vis, &item.ident),
        ImplItem::Macro(item) => macros.push(item.mac.tokens.clone()),
        _ => return Err(Unread),
    }
    Ok(())
}

/// Adds the name of one public item of an extern block.
fn foreign_item(
    item: &ForeignItem,
    names: &mut BTreeSet<String>,
    macros: &mut Vec<TokenStream>,
) -> Result<(), Unread> {
    match item {
        ForeignItem::Fn(item) => declare(names, &item.vis, &item.sig.ident),
        ForeignItem::Static(item) => declare(names, &item.vis, &item.ident),
        ForeignItem::Type(item) => declare(names, &item.vis, &item.ident),
        ForeignItem::Macro(item) => macros.push(item.mac.tokens.clone()),
        _ => return Err(Unread),
    }
    Ok(())
}
