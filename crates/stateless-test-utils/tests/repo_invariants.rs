//! Executable repository-wide policy invariants parsed via TOML, Rust AST (`syn`), and YAML.
//!
//! Each invariant enforces a workspace convention directly in code:
//! 1. Every workspace crate carries `LICENSE-APACHE` / `LICENSE-MIT` symlinks to the root and
//!    inherits workspace package metadata and `[lints]`.
//! 2. Every `[workspace.dependencies]` entry explicitly sets `default-features = false`.
//! 3. Root `Cargo.toml` and any `.cargo/config*.toml` carry no `[patch]` or `[replace]` overrides.
//! 4. Every `#[instrument(...)]`, `#[tracing::instrument(...)]`, `#[::tracing::instrument(...)]`,
//!    and `#[cfg_attr(..., *instrument(...))]` attribute specifies `skip_all`.
//! 5. Library public/crate-public APIs return typed errors rather than `Result<_, String>` or
//!    `Result<_, &str>`.
//! 6. Clap `bool` flags backed by `env` never participate in declarative conflicts/requires/groups
//!    (from either the `bool` field or any sibling field), because clap v4 treats `ENV=false` as
//!    present.
//! 7. Every `.github/workflows/*.{yml,yaml}` `actions/checkout` step disables `persist-credentials:
//!    false` unless its `(workflow, job)` pair is explicitly allowlisted.

use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

use syn::visit::{self, Visit};

// ---------------------------------------------------------------------------
// Workspace discovery & file collection
// ---------------------------------------------------------------------------

/// Locates the workspace root at runtime (never compile-time `env!`), so a shared
/// `CARGO_TARGET_DIR` across worktrees always scans the active checkout.
fn workspace_root() -> PathBuf {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .expect("CARGO_MANIFEST_DIR must be set at runtime by Cargo");
    Path::new(&manifest_dir)
        .parent()
        .and_then(Path::parent)
        .expect("crates/stateless-test-utils is two levels below workspace root")
        .to_path_buf()
}

fn parse_toml_table(src: &str, label: &str) -> toml::Table {
    toml::from_str(src).unwrap_or_else(|e| panic!("failed to parse TOML {label}: {e}"))
}

fn parse_workspace_members(manifest_src: &str) -> Vec<String> {
    let table = parse_toml_table(manifest_src, "root Cargo.toml");
    let members = table
        .get("workspace")
        .and_then(toml::Value::as_table)
        .and_then(|w| w.get("members"))
        .and_then(toml::Value::as_array)
        .expect("root Cargo.toml must define [workspace].members array");

    let mut out: Vec<String> = members
        .iter()
        .map(|v| v.as_str().expect("[workspace].members entries must be strings").to_owned())
        .collect();
    out.sort();
    assert!(!out.is_empty(), "root Cargo.toml [workspace].members must not be empty");
    out
}

fn workspace_members(root: &Path) -> Vec<String> {
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    parse_workspace_members(&manifest)
}

/// Recursively collects `.rs` files under `dir`, skipping symlinks to avoid cycles, and sorts the
/// resulting list deterministically.
fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => panic!("read_dir {}: {e}", dir.display()),
    };
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("read_dir entry in {}: {e}", dir.display()));
        let ft = entry
            .file_type()
            .unwrap_or_else(|e| panic!("file_type {}: {e}", entry.path().display()));
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_rs_files(&path, out);
        } else if ft.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn collect_all_member_rs_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for member in workspace_members(root) {
        collect_rs_files(&root.join(member), &mut out);
    }
    out.sort();
    out
}

fn collect_member_src_rs_files(root: &Path, prefix: Option<&str>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for member in workspace_members(root) {
        if let Some(p) = prefix &&
            !member.starts_with(p)
        {
            continue;
        }
        collect_rs_files(&root.join(&member).join("src"), &mut out);
    }
    out.sort();
    out
}

fn is_test_only_file(rel: &Path) -> bool {
    if rel.starts_with("crates/stateless-test-utils") {
        return true;
    }
    if matches!(rel.file_name().and_then(|n| n.to_str()), Some("tests.rs" | "test_support.rs")) {
        return true;
    }
    rel.components()
        .any(|c| matches!(c.as_os_str().to_str(), Some("tests" | "benches" | "examples")))
}

// ---------------------------------------------------------------------------
// Shared AST helpers (`#[cfg(test)]` detection & path matching)
// ---------------------------------------------------------------------------

fn is_cfg_test_meta(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(p) => p.is_ident("test"),
        syn::Meta::List(list) if list.path.is_ident("all") => {
            let mut has_test = false;
            let _ = list.parse_nested_meta(|nested| {
                if nested.path.is_ident("test") && !nested.input.peek(syn::Token![=]) {
                    has_test = true;
                } else if nested.path.is_ident("all") {
                    let mut inner_has_test = false;
                    let _ = nested.parse_nested_meta(|m| {
                        if m.path.is_ident("test") {
                            inner_has_test = true;
                        }
                        skip_nested_meta_value(&m);
                        Ok(())
                    });
                    if inner_has_test {
                        has_test = true;
                    }
                } else {
                    skip_nested_meta_value(&nested);
                }
                Ok(())
            });
            has_test
        }
        syn::Meta::List(list) if list.path.is_ident("any") => {
            let mut saw_any = false;
            let mut all_test = true;
            let _ = list.parse_nested_meta(|nested| {
                saw_any = true;
                if !nested.path.is_ident("test") || nested.input.peek(syn::Token![=]) {
                    all_test = false;
                }
                skip_nested_meta_value(&nested);
                Ok(())
            });
            saw_any && all_test
        }
        // `#[cfg(not(test))]` and everything else compiles in production.
        _ => false,
    }
}

fn skip_nested_meta_value(meta: &syn::meta::ParseNestedMeta<'_>) {
    if meta.input.peek(syn::Token![=]) {
        let _ = meta.value().and_then(|v| v.parse::<syn::Expr>());
    } else if meta.input.peek(syn::token::Paren) {
        let _ = meta.parse_nested_meta(|nested| {
            skip_nested_meta_value(&nested);
            Ok(())
        });
    }
}

fn has_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let Ok(inner) = attr.parse_args::<syn::Meta>() else {
            return false;
        };
        is_cfg_test_meta(&inner)
    })
}

fn item_attrs(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Const(i) => &i.attrs,
        syn::Item::Enum(i) => &i.attrs,
        syn::Item::ExternCrate(i) => &i.attrs,
        syn::Item::Fn(i) => &i.attrs,
        syn::Item::ForeignMod(i) => &i.attrs,
        syn::Item::Impl(i) => &i.attrs,
        syn::Item::Macro(i) => &i.attrs,
        syn::Item::Mod(i) => &i.attrs,
        syn::Item::Static(i) => &i.attrs,
        syn::Item::Struct(i) => &i.attrs,
        syn::Item::Trait(i) => &i.attrs,
        syn::Item::TraitAlias(i) => &i.attrs,
        syn::Item::Type(i) => &i.attrs,
        syn::Item::Union(i) => &i.attrs,
        syn::Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &syn::ImplItem) -> &[syn::Attribute] {
    match item {
        syn::ImplItem::Const(i) => &i.attrs,
        syn::ImplItem::Fn(i) => &i.attrs,
        syn::ImplItem::Type(i) => &i.attrs,
        syn::ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &syn::TraitItem) -> &[syn::Attribute] {
    match item {
        syn::TraitItem::Const(i) => &i.attrs,
        syn::TraitItem::Fn(i) => &i.attrs,
        syn::TraitItem::Type(i) => &i.attrs,
        syn::TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn unwrap_type_wrappers(mut ty: &syn::Type) -> &syn::Type {
    loop {
        match ty {
            syn::Type::Group(g) => ty = &g.elem,
            syn::Type::Paren(p) => ty = &p.elem,
            _ => return ty,
        }
    }
}

fn path_segment_names(path: &syn::Path) -> Vec<String> {
    path.segments.iter().map(|s| s.ident.to_string()).collect()
}

/// Skips one balanced token tree (an ident, punct, literal, or entire `(...)`/`[...]`/`{...}`
/// group) on a `ParseStream`.
fn skip_one_token_tree(input: syn::parse::ParseStream<'_>) -> syn::Result<()> {
    input.step(|cursor| match cursor.token_tree() {
        Some((_, next)) => Ok(((), next)),
        None => Err(cursor.error("unexpected end of tokens")),
    })
}

// ---------------------------------------------------------------------------
// Invariant 1: Workspace crate license symlinks & inherited metadata
// ---------------------------------------------------------------------------

fn check_member_manifest_metadata(manifest_src: &str, member: &str) -> Vec<String> {
    let table = parse_toml_table(manifest_src, &format!("{member}/Cargo.toml"));
    let mut violations = Vec::new();

    let package = table.get("package").and_then(toml::Value::as_table);
    for field in ["version", "edition", "rust-version", "license", "repository"] {
        let inherited = package
            .and_then(|p| p.get(field))
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("workspace")) ==
            Some(&toml::Value::Boolean(true));
        if !inherited {
            violations
                .push(format!("{member}/Cargo.toml: missing `[package].{field}.workspace = true`"));
        }
    }

    let lints_inherited =
        table.get("lints").and_then(toml::Value::as_table).and_then(|t| t.get("workspace")) ==
            Some(&toml::Value::Boolean(true));
    if !lints_inherited {
        violations.push(format!("{member}/Cargo.toml: missing `[lints] workspace = true`"));
    }

    violations
}

/// Every workspace crate directory holds symlinks to the root `LICENSE-APACHE` and `LICENSE-MIT`
/// (resolved by `cargo package` / `cargo vendor`) and inherits workspace metadata and `[lints]`.
#[test]
fn every_workspace_crate_has_license_symlinks_and_inherited_metadata() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for member in workspace_members(&root) {
        let dir = root.join(&member);
        for license in ["LICENSE-APACHE", "LICENSE-MIT"] {
            let link = dir.join(license);
            #[cfg(unix)]
            {
                let meta = fs::symlink_metadata(&link)
                    .unwrap_or_else(|e| panic!("{member}/{license} missing: {e}"));
                if !meta.file_type().is_symlink() {
                    violations.push(format!(
                        "{member}/{license} must be a symlink to the root license file"
                    ));
                    continue;
                }
                let resolved = fs::canonicalize(&link)
                    .unwrap_or_else(|e| panic!("{member}/{license} broken symlink: {e}"));
                let expected = fs::canonicalize(root.join(license)).unwrap();
                if resolved != expected {
                    violations.push(format!("{member}/{license} points to wrong target"));
                }
            }
            #[cfg(not(unix))]
            {
                if fs::metadata(&link).is_err() {
                    violations.push(format!("{member}/{license} missing"));
                }
            }
        }

        let toml_src = fs::read_to_string(dir.join("Cargo.toml"))
            .unwrap_or_else(|e| panic!("read {member}/Cargo.toml: {e}"));
        violations.extend(check_member_manifest_metadata(&toml_src, &member));
    }

    assert!(
        violations.is_empty(),
        "workspace crate metadata/license violations:\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Invariant 2: `[workspace.dependencies]` disables default features
// ---------------------------------------------------------------------------

fn check_workspace_deps_default_features(manifest_src: &str) -> Vec<String> {
    let table = parse_toml_table(manifest_src, "root Cargo.toml");
    let deps = table
        .get("workspace")
        .and_then(toml::Value::as_table)
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
        .expect("root Cargo.toml must define [workspace.dependencies]");
    assert!(!deps.is_empty(), "[workspace.dependencies] must not be empty");

    let mut names: Vec<&String> = deps.keys().collect();
    names.sort();

    let mut violations = Vec::new();
    for name in names {
        let spec = &deps[name];
        let disabled = spec.as_table().and_then(|t| t.get("default-features")) ==
            Some(&toml::Value::Boolean(false));
        if !disabled {
            violations.push(format!("{name}: missing `default-features = false`"));
        }
    }
    violations
}

/// Every entry in `[workspace.dependencies]` explicitly sets `default-features = false`, so crates
/// opt into only the features they need (`no_std` safety, avoiding implicit `reqwest/http2`, etc.).
#[test]
fn workspace_dependencies_disable_default_features() {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    let violations = check_workspace_deps_default_features(&manifest);
    assert!(
        violations.is_empty(),
        "[workspace.dependencies] entries missing `default-features = false`:\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Invariant 3: No `[patch]` or `[replace]` overrides
// ---------------------------------------------------------------------------

fn check_no_dependency_patches(toml_src: &str, label: &str) -> Vec<String> {
    let table = parse_toml_table(toml_src, label);
    let mut violations = Vec::new();
    for key in ["patch", "replace"] {
        if table.contains_key(key) {
            violations.push(format!("{label}: contains forbidden `{key}` override table"));
        }
    }
    violations
}

/// Root `Cargo.toml` and any `.cargo/config*.toml` must not carry `[patch]` / `[replace]`
/// overrides. If an emergency upstream patch is ever needed, this check fails loudly so the
/// override is explicitly reviewed and removed once upstream releases.
#[test]
fn no_workspace_dependency_patches() {
    let root = workspace_root();
    let mut violations = Vec::new();

    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    violations.extend(check_no_dependency_patches(&manifest, "Cargo.toml"));

    match fs::read_dir(root.join(".cargo")) {
        Ok(entries) => {
            let mut configs = Vec::new();
            for entry in entries {
                let entry = entry.expect("read_dir .cargo entry");
                let ft = entry.file_type().expect("file_type .cargo entry");
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let path = entry.path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name == "config" || (name.starts_with("config") && name.ends_with(".toml")) {
                    configs.push(path);
                }
            }
            configs.sort();
            for path in configs {
                let rel = path.strip_prefix(&root).unwrap_or(&path);
                let src = fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("read {}: {e}", rel.display()));
                violations.extend(check_no_dependency_patches(&src, &rel.display().to_string()));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => panic!("read_dir .cargo: {e}"),
    }

    assert!(
        violations.is_empty(),
        "unexpected dependency patch/replace override(s):\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Invariant 4: `#[instrument(...)]` requires `skip_all`
// ---------------------------------------------------------------------------

fn is_instrument_path(path: &syn::Path) -> bool {
    let segs = path_segment_names(path);
    matches!(segs.as_slice(), [s] if s == "instrument") ||
        matches!(segs.as_slice(), [a, b] if a == "tracing" && b == "instrument")
}

/// Checks whether an `instrument(...)` attribute meta includes a standalone top-level `skip_all`
/// argument (ignoring comments, string literals, nested `fields(skip_all_marker = ...)`, and
/// brackets inside expressions such as `items[0]`).
fn instrument_meta_has_skip_all(meta: &syn::Meta) -> bool {
    let syn::Meta::List(list) = meta else {
        return false;
    };
    let mut found = false;
    let parser = |input: syn::parse::ParseStream<'_>| -> syn::Result<()> {
        while !input.is_empty() {
            if input.peek(syn::Ident) {
                let ident: syn::Ident = input.parse()?;
                if ident == "skip_all" && (input.is_empty() || input.peek(syn::Token![,])) {
                    found = true;
                }
            }
            while !input.is_empty() && !input.peek(syn::Token![,]) {
                skip_one_token_tree(input)?;
            }
            if input.peek(syn::Token![,]) {
                let _: syn::Token![,] = input.parse()?;
            }
        }
        Ok(())
    };
    let _ = syn::parse::Parser::parse2(parser, list.tokens.clone());
    found
}

fn check_instrument_meta(meta: &syn::Meta, file_label: &str, violations: &mut Vec<String>) {
    if is_instrument_path(meta.path()) {
        if !instrument_meta_has_skip_all(meta) {
            let path_str = path_segment_names(meta.path()).join("::");
            violations.push(format!("{file_label}: `#[{path_str}(...)]` is missing `skip_all`"));
        }
        return;
    }

    if meta.path().is_ident("cfg_attr") &&
        let syn::Meta::List(list) = meta
    {
        let parser = |input: syn::parse::ParseStream<'_>| -> syn::Result<()> {
            // Skip the leading `cfg` predicate up to the first top-level comma.
            while !input.is_empty() && !input.peek(syn::Token![,]) {
                skip_one_token_tree(input)?;
            }
            while input.peek(syn::Token![,]) {
                let _: syn::Token![,] = input.parse()?;
                if input.is_empty() {
                    break;
                }
                let fork = input.fork();
                if fork.parse::<syn::Meta>().is_ok() &&
                    (fork.is_empty() || fork.peek(syn::Token![,]))
                {
                    let nested_meta: syn::Meta = input.parse()?;
                    check_instrument_meta(&nested_meta, file_label, violations);
                } else {
                    while !input.is_empty() && !input.peek(syn::Token![,]) {
                        skip_one_token_tree(input)?;
                    }
                }
            }
            Ok(())
        };
        let _ = syn::parse::Parser::parse2(parser, list.tokens.clone());
    }
}

struct InstrumentVisitor<'a> {
    file_label: &'a str,
    violations: Vec<String>,
}

impl<'ast> Visit<'ast> for InstrumentVisitor<'_> {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        check_instrument_meta(&attr.meta, self.file_label, &mut self.violations);
    }
}

fn check_instrument_attributes(src: &str, file_label: &str) -> Vec<String> {
    let file = syn::parse_file(src).unwrap_or_else(|e| panic!("syn parse {file_label}: {e}"));
    let mut visitor = InstrumentVisitor { file_label, violations: Vec::new() };
    visitor.visit_file(&file);
    visitor.violations
}

/// Every `#[instrument(...)]`, `#[tracing::instrument(...)]`, `#[::tracing::instrument(...)]`, and
/// `#[cfg_attr(..., *instrument(...))]` attribute must specify `skip_all`, so large types
/// (blocks, witnesses, RPC handlers) are never formatted into tracing spans by accident.
#[test]
fn instrument_attributes_require_skip_all() {
    let root = workspace_root();
    let files = collect_all_member_rs_files(&root);
    assert!(!files.is_empty(), "expected workspace Rust source files");

    let mut violations = Vec::new();
    for path in files {
        let rel = path.strip_prefix(&root).unwrap_or(&path);
        let content =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", rel.display()));
        violations.extend(check_instrument_attributes(&content, &rel.display().to_string()));
    }

    assert!(
        violations.is_empty(),
        "tracing #[instrument] attributes missing `skip_all`:\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Invariant 5: Library public APIs use typed errors (no `Result<_, String>` / `&str`)
// ---------------------------------------------------------------------------

/// Existing documented zero-dependency constructors in `stateless-r2` that predate this invariant;
/// changing them is a breaking `stateless-r2` API change and belongs in its own PR. Every other
/// public API in `stateless-r2` (and any new one) is enforced without exception.
const GRANDFATHERED_STRING_ERROR_APIS: &[(&str, &str)] = &[
    ("crates/stateless-r2/src/fetch.rs", "new"),
    ("crates/stateless-r2/src/fetch.rs", "new_custom_domain"),
];

fn is_non_private(vis: &syn::Visibility) -> bool {
    !matches!(vis, syn::Visibility::Inherited)
}

fn is_string_or_str_type(ty: &syn::Type) -> bool {
    match unwrap_type_wrappers(ty) {
        syn::Type::Path(tp) if tp.qself.is_none() => {
            let segs = path_segment_names(&tp.path);
            matches!(
                segs.as_slice(),
                [a] if a == "String"
            ) || matches!(
                segs.as_slice(),
                [a, b, c] if (a == "alloc" || a == "std") && b == "string" && c == "String"
            )
        }
        syn::Type::Reference(tr) => match unwrap_type_wrappers(&tr.elem) {
            syn::Type::Path(tp) if tp.qself.is_none() => {
                let segs = path_segment_names(&tp.path);
                matches!(segs.as_slice(), [a] if a == "str") ||
                    matches!(
                        segs.as_slice(),
                        [a, b, c] if (a == "core" || a == "std") && b == "primitive" && c == "str"
                    )
            }
            _ => false,
        },
        _ => false,
    }
}

fn is_stringly_typed_result(ty: &syn::Type) -> bool {
    match unwrap_type_wrappers(ty) {
        syn::Type::Path(tp) => {
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            if last.ident != "Result" {
                return false;
            }
            let syn::PathArguments::AngleBracketed(ab) = &last.arguments else {
                return false;
            };
            let type_args: Vec<&syn::Type> = ab
                .args
                .iter()
                .filter_map(|arg| match arg {
                    syn::GenericArgument::Type(t) => Some(t),
                    _ => None,
                })
                .collect();
            type_args.len() == 2 && is_string_or_str_type(type_args[1])
        }
        syn::Type::ImplTrait(it) => it.bounds.iter().any(|bound| {
            let syn::TypeParamBound::Trait(tb) = bound else {
                return false;
            };
            let Some(last) = tb.path.segments.last() else {
                return false;
            };
            let syn::PathArguments::AngleBracketed(ab) = &last.arguments else {
                return false;
            };
            ab.args.iter().any(|arg| match arg {
                syn::GenericArgument::AssocType(assoc) if assoc.ident == "Output" => {
                    is_stringly_typed_result(&assoc.ty)
                }
                _ => false,
            })
        }),
        _ => false,
    }
}

fn is_stringly_typed_return(output: &syn::ReturnType) -> bool {
    match output {
        syn::ReturnType::Default => false,
        syn::ReturnType::Type(_, ty) => is_stringly_typed_result(ty),
    }
}

struct TypedErrorVisitor<'a> {
    file_label: &'a str,
    violations: Vec<(String, String)>,
}

impl<'ast> Visit<'ast> for TypedErrorVisitor<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if has_cfg_test(item_attrs(item)) {
            return;
        }
        match item {
            // Do not descend into function bodies; local helper functions are not public APIs.
            syn::Item::Fn(item_fn)
                if is_non_private(&item_fn.vis) &&
                    is_stringly_typed_return(&item_fn.sig.output) =>
            {
                let name = item_fn.sig.ident.to_string();
                self.violations.push((
                    name.clone(),
                    format!("{}: `fn {name}` returns a stringly-typed `Result`", self.file_label),
                ));
            }
            syn::Item::Type(item_ty)
                if is_non_private(&item_ty.vis) && is_stringly_typed_result(&item_ty.ty) =>
            {
                let name = item_ty.ident.to_string();
                self.violations.push((
                    name.clone(),
                    format!("{}: `type {name}` aliases a stringly-typed `Result`", self.file_label),
                ));
            }
            syn::Item::Impl(item_impl) if item_impl.trait_.is_none() => {
                for impl_item in &item_impl.items {
                    if has_cfg_test(impl_item_attrs(impl_item)) {
                        continue;
                    }
                    if let syn::ImplItem::Fn(method) = impl_item &&
                        is_non_private(&method.vis) &&
                        is_stringly_typed_return(&method.sig.output)
                    {
                        let name = method.sig.ident.to_string();
                        self.violations.push((
                            name.clone(),
                            format!(
                                "{}: `fn {name}` returns a stringly-typed `Result`",
                                self.file_label
                            ),
                        ));
                    }
                }
            }
            syn::Item::Trait(item_trait) if is_non_private(&item_trait.vis) => {
                for trait_item in &item_trait.items {
                    if has_cfg_test(trait_item_attrs(trait_item)) {
                        continue;
                    }
                    match trait_item {
                        syn::TraitItem::Fn(method)
                            if is_stringly_typed_return(&method.sig.output) =>
                        {
                            let name = method.sig.ident.to_string();
                            self.violations.push((
                                name.clone(),
                                format!(
                                    "{}: trait method `fn {name}` returns a stringly-typed `Result`",
                                    self.file_label
                                ),
                            ));
                        }
                        syn::TraitItem::Type(assoc) => {
                            if let Some((_, default_ty)) = &assoc.default &&
                                is_stringly_typed_result(default_ty)
                            {
                                let name = assoc.ident.to_string();
                                self.violations.push((
                                    name.clone(),
                                    format!(
                                        "{}: trait associated `type {name}` defaults to a stringly-typed `Result`",
                                        self.file_label
                                    ),
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            }
            syn::Item::Mod(_) => visit::visit_item(self, item),
            _ => {}
        }
    }
}

fn check_typed_errors(src: &str, file_label: &str) -> Vec<(String, String)> {
    let file = syn::parse_file(src).unwrap_or_else(|e| panic!("syn parse {file_label}: {e}"));
    let mut visitor = TypedErrorVisitor { file_label, violations: Vec::new() };
    visitor.visit_file(&file);
    visitor.violations
}

/// Library crates (`crates/*`, excluding `stateless-test-utils`) must expose typed error enums on
/// public / crate-public APIs rather than `Result<_, String>` or `Result<_, &str>`.
#[test]
fn library_public_apis_use_typed_errors() {
    let root = workspace_root();
    let files = collect_member_src_rs_files(&root, Some("crates/"));

    let mut scanned_crates = BTreeSet::new();
    let mut matched_grandfathered = BTreeSet::new();
    let mut violations = Vec::new();

    for path in files {
        let rel = path.strip_prefix(&root).unwrap_or(&path);
        if is_test_only_file(rel) {
            continue;
        }
        if let Some(crate_dir) = rel.components().nth(1).and_then(|c| c.as_os_str().to_str()) {
            scanned_crates.insert(crate_dir.to_owned());
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let content = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel_str}: {e}"));
        for (item_name, detail) in check_typed_errors(&content, &rel_str) {
            if GRANDFATHERED_STRING_ERROR_APIS.contains(&(rel_str.as_str(), item_name.as_str())) {
                matched_grandfathered.insert((rel_str.clone(), item_name));
            } else {
                violations.push(detail);
            }
        }
    }

    for expected in ["stateless-common", "stateless-core", "stateless-db", "stateless-r2"] {
        assert!(
            scanned_crates.contains(expected),
            "expected library crate `{expected}` to be scanned by typed-error invariant"
        );
    }

    for &(file, item) in GRANDFATHERED_STRING_ERROR_APIS {
        assert!(
            matched_grandfathered.contains(&(file.to_owned(), item.to_owned())),
            "grandfathered entry ({file}, {item}) is no longer stringly-typed — remove it from GRANDFATHERED_STRING_ERROR_APIS"
        );
    }

    assert!(
        violations.is_empty(),
        "library public API(s) returning stringly-typed `Result` instead of a typed error:\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Invariant 6: Clap `bool` + `env` flags avoid declarative conflicts/requires/groups
// ---------------------------------------------------------------------------

const CLAP_CONFLICT_KEYS: &[&str] = &[
    "conflicts_with",
    "conflicts_with_all",
    "requires",
    "requires_if",
    "requires_ifs",
    "required_unless_present",
    "required_unless_present_all",
    "required_unless_present_any",
    "exclusive",
    "group",
];

const CLAP_REFERENCE_KEYS: &[&str] = &[
    "conflicts_with",
    "conflicts_with_all",
    "requires",
    "requires_if",
    "requires_ifs",
    "required_unless_present",
    "required_unless_present_all",
    "required_unless_present_any",
];

fn is_bool_type(ty: &syn::Type) -> bool {
    match unwrap_type_wrappers(ty) {
        syn::Type::Path(tp) if tp.qself.is_none() => {
            let segs = path_segment_names(&tp.path);
            matches!(segs.as_slice(), [a] if a == "bool") ||
                matches!(
                    segs.as_slice(),
                    [a, b, c] if (a == "core" || a == "std") && b == "primitive" && c == "bool"
                )
        }
        _ => false,
    }
}

fn collect_str_literals(expr: &syn::Expr, out: &mut Vec<String>) {
    match expr {
        syn::Expr::Lit(lit) => {
            if let syn::Lit::Str(s) = &lit.lit {
                out.push(s.value());
            }
        }
        syn::Expr::Array(arr) => {
            for elem in &arr.elems {
                collect_str_literals(elem, out);
            }
        }
        syn::Expr::Tuple(tup) => {
            for elem in &tup.elems {
                collect_str_literals(elem, out);
            }
        }
        syn::Expr::Reference(r) => collect_str_literals(&r.expr, out),
        syn::Expr::Group(g) => collect_str_literals(&g.expr, out),
        syn::Expr::Paren(p) => collect_str_literals(&p.expr, out),
        _ => {}
    }
}

struct ClapFieldInfo {
    ident: String,
    clap_id: String,
    is_bool: bool,
    has_env: bool,
    self_conflicts: Vec<String>,
    referenced_ids: Vec<(String, String)>,
}

fn inspect_clap_field(field: &syn::Field) -> Option<ClapFieldInfo> {
    if has_cfg_test(&field.attrs) {
        return None;
    }
    let ident = field.ident.as_ref()?.to_string();
    let mut clap_id = ident.clone();
    let mut has_env = false;
    let mut self_conflicts = Vec::new();
    let mut referenced_ids = Vec::new();

    for attr in &field.attrs {
        if !(attr.path().is_ident("arg") || attr.path().is_ident("clap")) {
            continue;
        }
        let syn::Meta::List(list) = &attr.meta else {
            continue;
        };
        let parser = |input: syn::parse::ParseStream<'_>| -> syn::Result<()> {
            while !input.is_empty() {
                if input.peek(syn::Ident) {
                    let key_ident: syn::Ident = input.parse()?;
                    let key = key_ident.to_string();
                    if key == "env" {
                        has_env = true;
                    }
                    if CLAP_CONFLICT_KEYS.contains(&key.as_str()) {
                        self_conflicts.push(key.clone());
                    }
                    if input.peek(syn::Token![=]) {
                        let _: syn::Token![=] = input.parse()?;
                        if let Ok(expr) = input.parse::<syn::Expr>() {
                            if key == "id" &&
                                let syn::Expr::Lit(lit) = &expr &&
                                let syn::Lit::Str(s) = &lit.lit
                            {
                                clap_id = s.value();
                            }
                            if CLAP_REFERENCE_KEYS.contains(&key.as_str()) {
                                let mut targets = Vec::new();
                                collect_str_literals(&expr, &mut targets);
                                for target in targets {
                                    referenced_ids.push((key.clone(), target));
                                }
                            }
                        }
                    } else if input.peek(syn::token::Paren) {
                        // Consume parenthesized argument list, e.g. `conflicts_with("foo")`.
                        let content;
                        syn::parenthesized!(content in input);
                        if CLAP_REFERENCE_KEYS.contains(&key.as_str()) {
                            while !content.is_empty() {
                                if let Ok(expr) = content.parse::<syn::Expr>() {
                                    let mut targets = Vec::new();
                                    collect_str_literals(&expr, &mut targets);
                                    for target in targets {
                                        referenced_ids.push((key.clone(), target));
                                    }
                                } else {
                                    skip_one_token_tree(&content)?;
                                }
                                if content.peek(syn::Token![,]) {
                                    let _: syn::Token![,] = content.parse()?;
                                }
                            }
                        } else {
                            while !content.is_empty() {
                                skip_one_token_tree(&content)?;
                            }
                        }
                    }
                }
                while !input.is_empty() && !input.peek(syn::Token![,]) {
                    skip_one_token_tree(input)?;
                }
                if input.peek(syn::Token![,]) {
                    let _: syn::Token![,] = input.parse()?;
                }
            }
            Ok(())
        };
        let _ = syn::parse::Parser::parse2(parser, list.tokens.clone());
    }

    Some(ClapFieldInfo {
        ident,
        clap_id,
        is_bool: is_bool_type(&field.ty),
        has_env,
        self_conflicts,
        referenced_ids,
    })
}

fn check_named_fields(
    fields: &syn::FieldsNamed,
    container_name: &str,
    file_label: &str,
    violations: &mut Vec<String>,
) {
    let infos: Vec<ClapFieldInfo> = fields.named.iter().filter_map(inspect_clap_field).collect();
    let bool_env_ids: BTreeSet<&str> = infos
        .iter()
        .filter(|f| f.is_bool && f.has_env)
        .flat_map(|f| [f.ident.as_str(), f.clap_id.as_str()])
        .collect();

    if bool_env_ids.is_empty() {
        return;
    }

    for info in &infos {
        if info.is_bool && info.has_env && !info.self_conflicts.is_empty() {
            violations.push(format!(
                "{file_label}: `{container_name}::{}` is a bool+env clap flag with declarative constraint(s): {}",
                info.ident,
                info.self_conflicts.join(", ")
            ));
        }
        for (attr_key, target) in &info.referenced_ids {
            if bool_env_ids.contains(target.as_str()) {
                violations.push(format!(
                    "{file_label}: `{container_name}::{}` uses `{attr_key}` referencing bool+env clap flag `{target}`",
                    info.ident
                ));
            }
        }
    }
}

struct ClapBoolEnvVisitor<'a> {
    file_label: &'a str,
    violations: Vec<String>,
}

impl<'ast> Visit<'ast> for ClapBoolEnvVisitor<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if has_cfg_test(item_attrs(item)) {
            return;
        }
        match item {
            syn::Item::Struct(s) => {
                if let syn::Fields::Named(ref named) = s.fields {
                    check_named_fields(
                        named,
                        &s.ident.to_string(),
                        self.file_label,
                        &mut self.violations,
                    );
                }
            }
            syn::Item::Enum(e) => {
                for variant in &e.variants {
                    if has_cfg_test(&variant.attrs) {
                        continue;
                    }
                    if let syn::Fields::Named(ref named) = variant.fields {
                        let container = format!("{}::{}", e.ident, variant.ident);
                        check_named_fields(
                            named,
                            &container,
                            self.file_label,
                            &mut self.violations,
                        );
                    }
                }
            }
            syn::Item::Mod(_) => visit::visit_item(self, item),
            _ => {}
        }
    }
}

fn check_clap_bool_env_conflicts(src: &str, file_label: &str) -> Vec<String> {
    let file = syn::parse_file(src).unwrap_or_else(|e| panic!("syn parse {file_label}: {e}"));
    let mut visitor = ClapBoolEnvVisitor { file_label, violations: Vec::new() };
    visitor.visit_file(&file);
    visitor.violations
}

/// Clap v4 treats `SetTrue` `bool` flags backed by `env = "..."` as *present* even when the env
/// var is set to `false`, breaking declarative `conflicts_with` / `requires` / `required_unless` /
/// `exclusive` / `group` constraints (from either the `bool` field or a sibling field). Validate
/// those cross-flag relationships post-parse in Rust instead.
#[test]
fn clap_bool_env_flags_do_not_use_declarative_conflicts() {
    let root = workspace_root();
    let files = collect_member_src_rs_files(&root, None);

    let mut scanned = BTreeSet::new();
    let mut violations = Vec::new();
    for path in files {
        let rel = path.strip_prefix(&root).unwrap_or(&path);
        if is_test_only_file(rel) {
            continue;
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        scanned.insert(rel_str.clone());
        let content = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel_str}: {e}"));
        violations.extend(check_clap_bool_env_conflicts(&content, &rel_str));
    }

    for required_file in [
        "crates/stateless-common/src/logging.rs",
        "crates/stateless-common/src/r2_args.rs",
        "bin/coverage-replayer/src/main.rs",
        "bin/debug-trace-server/src/cli.rs",
        "bin/stateless-validator/src/app.rs",
    ] {
        assert!(
            scanned.contains(required_file),
            "expected `{required_file}` to be scanned by clap bool+env invariant"
        );
    }

    assert!(
        violations.is_empty(),
        "clap bool+env flag(s) using declarative conflict/requires/group attributes:\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Invariant 7: CI `actions/checkout` steps disable `persist-credentials: false`
// ---------------------------------------------------------------------------

/// Explicit `(workflow_file, job_id, rationale)` allowlist for `actions/checkout` steps that are
/// permitted to omit `persist-credentials: false`. Note `claude.yml#pr-review` sets
/// `persist-credentials: false` and is intentionally NOT allowlisted.
const CHECKOUT_CREDENTIAL_ALLOWLIST: &[(&str, &str, &str)] = &[
    (
        "claude.yml",
        "interactive",
        "claude-interactive commits/pushes via git credentials (see .github/ci-credentials.md)",
    ),
    (
        "claude.yml",
        "label-check",
        "read-only contents: read checkout managed by shared claude-label-check action",
    ),
    (
        "claude.yml",
        "issue-triage",
        "read-only contents: read checkout managed by shared claude-issue-triage action",
    ),
];

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                    return line[..i].trim_end();
                }
                _ => {}
            }
        }
        i += 1;
    }
    line.trim_end()
}

fn unquote_yaml_scalar(s: &str) -> &str {
    let s = s.trim();
    if s.len() >= 2 &&
        ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn starts_block_scalar(value_after_colon: &str) -> bool {
    let v = value_after_colon.trim();
    matches!(v, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

#[derive(Debug, PartialEq, Eq)]
struct CheckoutFinding {
    job_id: String,
    line: usize,
    has_persist_false: bool,
}

fn parse_workflow_checkouts(yaml: &str) -> Vec<CheckoutFinding> {
    let raw_lines: Vec<&str> = yaml.lines().collect();
    let mut findings = Vec::new();

    let mut block_scalar_parent_indent: Option<usize> = None;
    let mut jobs_indent: Option<usize> = None;
    let mut job_indent: Option<usize> = None;
    let mut current_job: Option<String> = None;
    let mut steps_indent: Option<usize> = None;
    let mut step_dash_indent: Option<usize> = None;

    struct StepBlock {
        job_id: String,
        lines: Vec<(usize, usize, String)>,
    }

    let mut current_step: Option<StepBlock> = None;

    let flush_step = |step: &mut Option<StepBlock>, out: &mut Vec<CheckoutFinding>| {
        let Some(StepBlock { job_id: job, lines: step_lines }) = step.take() else {
            return;
        };
        let mut is_checkout = false;
        let mut checkout_line = step_lines.first().map_or(0, |l| l.0);
        let mut step_key_indent: Option<usize> = None;
        let mut with_indent: Option<usize> = None;
        let mut has_persist_false = false;

        for (idx, (line_no, indent, text)) in step_lines.iter().enumerate() {
            let (eff_indent, entry) = if idx == 0 {
                let rest = text.strip_prefix('-').unwrap_or(text);
                let after_dash = rest.trim_start();
                if after_dash.is_empty() {
                    continue;
                }
                let spaces = rest.len() - after_dash.len();
                (*indent + 1 + spaces, after_dash)
            } else {
                (*indent, text.as_str())
            };

            let key_indent = *step_key_indent.get_or_insert(eff_indent);

            if let Some(wi) = with_indent {
                if eff_indent <= wi {
                    with_indent = None;
                } else if let Some((k, v)) = entry.split_once(':') &&
                    k.trim() == "persist-credentials" &&
                    unquote_yaml_scalar(v) == "false"
                {
                    has_persist_false = true;
                }
            }

            if with_indent.is_none() &&
                eff_indent == key_indent &&
                let Some((k, v)) = entry.split_once(':')
            {
                let key = k.trim();
                let val = unquote_yaml_scalar(v);
                if key == "uses" &&
                    (val == "actions/checkout" || val.starts_with("actions/checkout@"))
                {
                    is_checkout = true;
                    checkout_line = *line_no;
                } else if key == "with" {
                    let trimmed_v = v.trim();
                    if trimmed_v.is_empty() {
                        with_indent = Some(eff_indent);
                    } else if let Some(flow) =
                        trimmed_v.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                    {
                        for pair in flow.split(',') {
                            if let Some((fk, fv)) = pair.split_once(':') &&
                                fk.trim() == "persist-credentials" &&
                                unquote_yaml_scalar(fv) == "false"
                            {
                                has_persist_false = true;
                            }
                        }
                    }
                }
            }
        }

        if is_checkout {
            out.push(CheckoutFinding { job_id: job, line: checkout_line, has_persist_false });
        }
    };

    for (idx, raw) in raw_lines.iter().enumerate() {
        let cleaned = strip_yaml_comment(raw);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = cleaned.bytes().take_while(|&b| b == b' ').count();

        if let Some(parent_indent) = block_scalar_parent_indent {
            if indent > parent_indent {
                continue;
            }
            block_scalar_parent_indent = None;
        }

        // Track block scalars (`run: |`, `if: |`, etc.) so embedded scripts never confuse parsing.
        let scalar_check_text = trimmed.strip_prefix('-').map_or(trimmed, str::trim_start);
        let enters_block_scalar =
            scalar_check_text.split_once(':').is_some_and(|(_, v)| starts_block_scalar(v));

        // Leave `jobs:` if we return to or above its indentation.
        if let Some(ji) = jobs_indent &&
            indent <= ji
        {
            flush_step(&mut current_step, &mut findings);
            jobs_indent = None;
            job_indent = None;
            current_job = None;
            steps_indent = None;
            step_dash_indent = None;
        }

        if jobs_indent.is_none() {
            if trimmed == "jobs:" {
                jobs_indent = Some(indent);
            }
            if enters_block_scalar {
                block_scalar_parent_indent = Some(indent);
            }
            continue;
        }

        // Inside `jobs:`: detect a job definition `<job_id>:`.
        if let Some(j_ind) = job_indent {
            if indent == j_ind {
                flush_step(&mut current_step, &mut findings);
                steps_indent = None;
                step_dash_indent = None;
                current_job = trimmed.strip_suffix(':').map(|s| s.trim().to_owned());
                if enters_block_scalar {
                    block_scalar_parent_indent = Some(indent);
                }
                continue;
            }
        } else if let Some(job_name) = trimmed.strip_suffix(':') {
            job_indent = Some(indent);
            current_job = Some(job_name.trim().to_owned());
            if enters_block_scalar {
                block_scalar_parent_indent = Some(indent);
            }
            continue;
        }

        // Inside a job: detect `steps:`.
        if let Some(si) = steps_indent &&
            indent <= si
        {
            flush_step(&mut current_step, &mut findings);
            steps_indent = None;
            step_dash_indent = None;
        }

        if steps_indent.is_none() {
            if trimmed == "steps:" {
                steps_indent = Some(indent);
            }
            if enters_block_scalar {
                block_scalar_parent_indent = Some(indent);
            }
            continue;
        }

        // Inside `steps:`: collect step list items delimited by `- ` at `step_dash_indent`.
        let is_dash = trimmed == "-" || trimmed.starts_with("- ");
        if is_dash && step_dash_indent.is_none_or(|d| indent == d) {
            flush_step(&mut current_step, &mut findings);
            step_dash_indent = Some(indent);
            let job = current_job.clone().unwrap_or_else(|| "<unknown>".to_owned());
            current_step =
                Some(StepBlock { job_id: job, lines: vec![(idx + 1, indent, trimmed.to_owned())] });
        } else if let Some(ref mut step) = current_step {
            step.lines.push((idx + 1, indent, trimmed.to_owned()));
        }

        if enters_block_scalar {
            block_scalar_parent_indent = Some(indent);
        }
    }

    flush_step(&mut current_step, &mut findings);
    findings
}

/// Every `.github/workflows/*.{yml,yaml}` `actions/checkout` step must set
/// `persist-credentials: false` unless its `(workflow, job)` pair is explicitly allowlisted.
#[test]
fn ci_checkouts_disable_persisted_credentials() {
    let root = workspace_root();
    let workflows_dir = root.join(".github/workflows");
    let mut workflow_files = Vec::new();
    for entry in fs::read_dir(&workflows_dir).expect("read .github/workflows") {
        let entry = entry.expect("read_dir .github/workflows entry");
        let ft = entry.file_type().expect("file_type workflow entry");
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        if matches!(path.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")) {
            workflow_files.push(path);
        }
    }
    workflow_files.sort();
    assert!(!workflow_files.is_empty(), "expected workflow files under .github/workflows");

    let mut total_checkouts = 0usize;
    let mut matched_allowlist = BTreeSet::new();
    let mut violations = Vec::new();

    for path in workflow_files {
        let file_name =
            path.file_name().and_then(|n| n.to_str()).expect("UTF-8 workflow filename").to_owned();
        let content = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {file_name}: {e}"));
        for finding in parse_workflow_checkouts(&content) {
            total_checkouts += 1;
            if finding.has_persist_false {
                continue;
            }
            let allowlisted = CHECKOUT_CREDENTIAL_ALLOWLIST
                .iter()
                .any(|&(wf, job, _)| wf == file_name && job == finding.job_id);
            if allowlisted {
                matched_allowlist.insert((file_name.clone(), finding.job_id));
            } else {
                violations.push(format!(
                    ".github/workflows/{file_name}:{} (job `{}`): actions/checkout missing `persist-credentials: false`",
                    finding.line, finding.job_id
                ));
            }
        }
    }

    assert!(total_checkouts > 0, "expected at least one actions/checkout step across workflows");

    for &(wf, job, _reason) in CHECKOUT_CREDENTIAL_ALLOWLIST {
        assert!(
            matched_allowlist.contains(&(wf.to_owned(), job.to_owned())),
            "allowlist entry ({wf}, {job}) did not match an exempt checkout — update CHECKOUT_CREDENTIAL_ALLOWLIST"
        );
    }

    assert!(
        violations.is_empty(),
        "CI checkout step(s) missing `persist-credentials: false`:\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Self-tests: positive detection AND zero false positives on adversarial inputs
// ---------------------------------------------------------------------------

#[test]
fn self_test_toml_metadata_and_members_parser() {
    // Single-line members array parses cleanly.
    let single_line = "[workspace]\nmembers = [\"crates/a\", \"bin/b\"]\n";
    assert_eq!(parse_workspace_members(single_line), vec!["bin/b", "crates/a"]);

    // CRLF, comments inside [lints], and dotted `lints.workspace = true` all pass.
    let valid_crlf = "\
[package]\r\n\
name = \"demo\"\r\n\
version.workspace = true\r\n\
edition.workspace = true\r\n\
rust-version.workspace = true\r\n\
license.workspace = true\r\n\
repository.workspace = true\r\n\
[lints]\r\n\
# inherited from root\r\n\
workspace = true\r\n";
    assert!(check_member_manifest_metadata(valid_crlf, "crates/demo").is_empty());

    let valid_dotted = "\
lints.workspace = true

[package]
name = \"demo\"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
repository.workspace = true
";
    assert!(check_member_manifest_metadata(valid_dotted, "crates/demo").is_empty());

    // Commented-out metadata and hardcoded version fail.
    let invalid = "\
[package]
name = \"demo\"
# version.workspace = true
version = \"1.0.0\"
edition.workspace = true
rust-version.workspace = true
license.workspace = true
repository.workspace = true
";
    let errs = check_member_manifest_metadata(invalid, "crates/demo");
    assert_eq!(errs.len(), 2, "expected version + lints violations, got: {errs:?}");
}

#[test]
fn self_test_workspace_deps_and_patch_detectors() {
    let deps_toml = "\
[workspace.dependencies]
ok_tight = { version = \"1\", default-features=false }
ok_braces = { version = \"1\", features = [\"a\"], default-features = false }
bad_comment = { version = \"1\", default-features = true } # default-features = false
bad_plain = \"1.0\"

[workspace.dependencies.ok_subtable]
version = \"1\"
default-features = false

[workspace.dependencies.bad_subtable]
version = \"1\"
";
    let dep_errs = check_workspace_deps_default_features(deps_toml);
    assert_eq!(dep_errs.len(), 3, "got: {dep_errs:?}");
    assert!(dep_errs.iter().any(|e| e.starts_with("bad_comment:")));
    assert!(dep_errs.iter().any(|e| e.starts_with("bad_plain:")));
    assert!(dep_errs.iter().any(|e| e.starts_with("bad_subtable:")));

    // Patch / replace forms including dotted keys and whitespace inside brackets.
    assert!(
        !check_no_dependency_patches("[patch.crates-io]\nfoo = { path = \"x\" }", "t").is_empty()
    );
    assert!(!check_no_dependency_patches("patch.crates-io.foo = { path = \"x\" }", "t").is_empty());
    assert!(
        !check_no_dependency_patches("[ patch.crates-io ]\nfoo = { path = \"x\" }", "t").is_empty()
    );
    assert!(
        !check_no_dependency_patches("[replace]\n\"foo:0.1.0\" = { path = \"x\" }", "t").is_empty()
    );
    assert!(check_no_dependency_patches("# [patch.crates-io]\n[workspace]\n", "t").is_empty());
}

#[test]
fn self_test_instrument_ast_checker() {
    let valid_src = r##"
        #[instrument(
            fields(first = items[0], %block_number, ?hash),
            skip_all
        )]
        fn ok_multiline(items: &[u8], block_number: u64, hash: u64) {}

        #[cfg_attr(feature = "std", tracing::instrument(skip_all, fields(x = arr[0])))]
        fn ok_cfg_attr(arr: &[u8]) {}

        #[instrument_other(foo)]
        fn ok_unrelated_attr() {}

        const IGNORED: &str = "#[instrument(skip(self))]";
    "##;
    assert!(check_instrument_attributes(valid_src, "valid.rs").is_empty());

    let invalid_src = r#"
        #[instrument]
        fn bare() {}

        #[tracing::instrument(skip(self), fields(skip_all_marker = 1))]
        fn fake_field_name() {}

        #[tracing::instrument(skip(self), fields(skip_all = 1))]
        fn nested_skip_all() {}

        #[::tracing::instrument(skip(self))]
        fn leading_colon() {}

        #[cfg_attr(feature = "std", tracing::instrument(skip(self)))]
        fn hidden_in_cfg_attr() {}

        #[cfg_attr(a, cfg_attr(b, instrument))]
        fn nested_cfg_attr() {}

        #[instrument(
            skip(self),
            // TODO: skip_all
        )]
        fn comment_only() {}

        #[instrument(name = "skip_all")]
        fn string_value() {}
    "#;
    let errs = check_instrument_attributes(invalid_src, "invalid.rs");
    assert_eq!(errs.len(), 8, "expected all 8 instrument violations, got: {errs:?}");
}

#[test]
fn self_test_typed_error_ast_checker() {
    let valid_src = r#"
        use std::collections::HashMap;
        pub struct MyError;
        pub fn map_ok() -> Result<HashMap<u64, String>, MyError> { todo!() }
        pub fn closure_param(_cb: impl Fn() -> Result<(), String>) -> u8 { 0 }
        fn private_fn() -> Result<(), String> { Ok(()) }
        pub type GoodAlias<T> = Result<T, MyError>;
        #[cfg(test)]
        pub fn test_only() -> Result<(), String> { Ok(()) }
        #[cfg(all(test, feature = "std"))]
        pub fn test_only_all() -> Result<(), String> { Ok(()) }
    "#;
    let valid_errs = check_typed_errors(valid_src, "valid.rs");
    assert!(valid_errs.is_empty(), "unexpected false positives: {valid_errs:?}");

    let invalid_src = r#"
        #[cfg(test)]
        mod mid_file_tests {}

        pub fn after_cfg_test() -> Result<(), String> { Ok(()) }
        pub(crate) async fn crate_async() -> Result<u64, std::string::String> { Ok(0) }
        pub(super) const fn super_const() -> Result<(), alloc::string::String> { Ok(()) }
        pub(in crate::x) unsafe fn in_unsafe() -> Result<(), &'static str> { Ok(()) }
        pub fn borrowed_str() -> Result<u8, &str> { Ok(0) }
        pub type BadAlias<T> = Result<T, String>;
        pub trait BadTrait {
            fn trait_fn(&self) -> Result<(), String>;
        }
        pub struct S;
        impl S {
            pub fn method(&self) -> Result<(), String> { Ok(()) }
        }
        pub fn rpitit() -> impl core::future::Future<Output = Result<(), String>> {
            async { Ok(()) }
        }
    "#;
    let errs = check_typed_errors(invalid_src, "invalid.rs");
    assert_eq!(errs.len(), 9, "expected all 9 typed-error violations, got: {errs:?}");
}

#[test]
fn self_test_clap_bool_env_ast_checker() {
    let valid_src = r#"
        struct SafeArgs {
            /// Requires `--other` and prevents mistakes (anchor, validated].
            #[arg(long, env = "SAFE_BOOL", help = "requires something")]
            safe_bool: bool,

            /// CLI-only bool without env is safe with conflicts_with.
            #[arg(long, conflicts_with = "other")]
            cli_only: bool,

            /// Non-bool env flag is safe with conflicts_with.
            #[arg(long, env = "OTHER", conflicts_with = "cli_only")]
            other: Option<String>,
        }

        #[cfg(test)]
        struct TestOnlyArgs {
            #[arg(long, env = "TEST_FLAG", conflicts_with = "x")]
            test_flag: bool,
        }
    "#;
    let valid_errs = check_clap_bool_env_conflicts(valid_src, "valid.rs");
    assert!(valid_errs.is_empty(), "unexpected false positives: {valid_errs:?}");

    let invalid_src = r#"
        #[cfg(test)]
        mod lockfile;

        struct BrokenArgs {
            #[arg(long, env = "DRY_RUN", conflicts_with = "out")]
            dry_run: bool,

            #[arg(long, env = "MODE_A", group = "mode")]
            mode_a: std::primitive::bool,

            #[arg(long, env = "EXCL", exclusive = true)]
            excl: bool,

            #[arg(long, env = "CLEAN")]
            clean: bool,

            #[arg(long, env = "OUT", conflicts_with = "clean")]
            out: Option<String>,

            #[arg(long, requires = "clean")]
            extra: Option<String>,
        }
    "#;
    let errs = check_clap_bool_env_conflicts(invalid_src, "invalid.rs");
    assert_eq!(errs.len(), 5, "expected 5 clap bool+env violations, got: {errs:?}");
}

#[test]
fn self_test_workflow_checkout_yaml_parser() {
    let yaml = r#"
name: Test
jobs:
  long-with-ok:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout with many inputs
        uses: actions/checkout@v4
        with:
          repository: org/repo
          ref: main
          token: tok
          ssh-key: ""
          submodules: recursive
          fetch-depth: 0
          lfs: false
          clean: true
          persist-credentials: false
      - name: Script mentioning checkout
        run: |
          echo "uses: actions/checkout@v4"
      # - uses: actions/checkout@v4

  comment-only-bad:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          # persist-credentials: false
          fetch-depth: 1

  next-step-bleed-bad:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: other/action@v1
        with:
          persist-credentials: false

  explicit-true-bad:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5 # v4
        with:
          persist-credentials: true
"#;

    let findings = parse_workflow_checkouts(yaml);
    assert_eq!(
        findings,
        vec![
            CheckoutFinding { job_id: "long-with-ok".into(), line: 8, has_persist_false: true },
            CheckoutFinding {
                job_id: "comment-only-bad".into(),
                line: 27,
                has_persist_false: false
            },
            CheckoutFinding {
                job_id: "next-step-bleed-bad".into(),
                line: 35,
                has_persist_false: false
            },
            CheckoutFinding {
                job_id: "explicit-true-bad".into(),
                line: 43,
                has_persist_false: false
            },
        ]
    );
}
