// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//! Public API checks on isolated source trees.

mod common;

use std::fs;
use std::path::Path;

use amussis_surface_sweep::{Surface, SweepError};
use common::{Fallible, fixture};

const SWEEP: &str = "public_surface.rs";

/// Writes one source file and one test file into a fixture crate.
fn plant(root: &Path, source: &str, test: &str) -> Fallible {
    let src = root.join("src");
    let tests = root.join("tests");
    fs::create_dir(&src)?;
    fs::create_dir(&tests)?;
    fs::write(src.join("lib.rs"), source)?;
    fs::write(tests.join(SWEEP), "fn sweep() { OnlyInSweep(); }")?;
    fs::write(tests.join("consumer.rs"), test)?;
    Ok(())
}

/// Reads the surface of a fixture crate with one source and one test file.
fn scan(source: &str, test: &str) -> Result<Surface, Box<dyn std::error::Error>> {
    fixture(|root| {
        plant(root, source, test)?;
        Ok(Surface::read(root, SWEEP)?)
    })
}

/// Collects public declarations, sorted and without duplicates.
#[test]
fn collects_sorted_distinct_public_declarations() -> Fallible {
    let surface = scan(
        r"
        pub struct Config {
            pub knob: u8,
            hidden: bool,
        }
        impl Config {
            pub const LIMIT: u8 = 5;
            pub const fn new() -> Self { Self { knob: 0, hidden: false } }
            pub fn get(&self) {}
        }
        pub static REGISTER: u8 = 0;
        pub type Alias = Config;
        pub fn run() {}
        // SAFETY: scanned as text, never compiled.
        pub unsafe fn reset() {}
        pub enum State { // }
            Idle,
            /* } */
            Busy(u8),
            Done { count: u8 },
        }
        pub trait Driver {
            // }
            const MODE: u8;
            type Output;
            fn drive(&self);
            fn get(&self) {
                fn nested() {}
            }
        }
        fn helper() {}
        pub(crate) fn internal() {}
        pub use crate::a::b;
        pub mod other;
        /* pub fn ignored() {} */
        ",
        "fn exercise() { run(); }",
    )?;
    assert_eq!(
        surface.names(),
        [
            "Alias", "Busy", "Config", "Done", "Driver", "Idle", "LIMIT", "MODE", "Output",
            "REGISTER", "State", "drive", "get", "knob", "new", "reset", "run",
        ]
    );
    Ok(())
}

/// Returns the names `source` declares, with a test that names nothing.
fn names(source: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(scan(source, "fn exercise() {}")?.names().to_vec())
}

/// Collects functions behind every qualifier.
#[test]
fn collects_functions_behind_every_qualifier() -> Fallible {
    let source = r#"
        pub async fn waits() {}
        // SAFETY: scanned as text, never compiled.
        pub const unsafe fn raw() {}
        // SAFETY: scanned as text, never compiled.
        pub async unsafe fn both() {}
        pub extern "C" fn exported() {}
        // SAFETY: scanned as text, never compiled.
        pub unsafe extern "C" fn foreign() {}
        pub extern fn bare() {}
        // SAFETY: scanned as text, never compiled.
        unsafe extern "C" {
            pub safe fn getpid() -> i32;
            pub static environ: u8;
            pub type Opaque;
            fn hidden();
        }
        "#;
    assert_eq!(
        names(source)?,
        [
            "Opaque", "bare", "both", "environ", "exported", "foreign", "getpid", "raw", "waits",
        ]
    );
    Ok(())
}

/// Collects unions, mutable statics and exported macros.
#[test]
fn collects_unions_mutable_statics_and_exported_macros() -> Fallible {
    let source = "
        pub union Bits { pub word: u32, hidden: u32 }
        pub static mut COUNTER: u8 = 0;
        #[macro_export]
        macro_rules! shared { () => {}; }
        macro_rules! private { () => {}; }
        mod inner { pub struct Deep; mod deeper { pub fn deepest() {} } }
    ";
    assert_eq!(
        names(source)?,
        ["Bits", "COUNTER", "Deep", "deepest", "shared", "word"]
    );
    Ok(())
}

/// Braces in literals do not hide members.
#[test]
fn braces_in_literals_do_not_hide_members() -> Fallible {
    let source = r##"
        pub trait Gate {
            const TEXT: &'static str = r#"
                // {
            "#;
            fn decide(&self);
            fn close(&self) -> char { '}' }
            fn after(&self);
        }
    "##;
    assert_eq!(names(source)?, ["Gate", "TEXT", "after", "close", "decide"]);
    Ok(())
}

/// Headers over several lines keep their members.
#[test]
fn headers_over_several_lines_keep_their_members() -> Fallible {
    let source = "
        pub trait Transform<T>
        where
            T: Copy,
        {
            fn apply(&self, value: T) -> T;
        }
        pub enum Choice<T>
        where
            T: Copy,
        {
            Some(T),
            Nothing,
        }
        pub fn
            spread() {}
    ";
    assert_eq!(
        names(source)?,
        ["Choice", "Nothing", "Some", "Transform", "apply", "spread"]
    );
    Ok(())
}

/// Variants with a discriminant or an attribute count as declarations.
#[test]
fn variants_with_a_discriminant_or_an_attribute_count() -> Fallible {
    let source = "
        #[repr(u8)]
        pub enum Class { Allow = 0, #[doc(hidden)] Refused = 1 }
        enum Private { Inside }
        trait Hidden { fn unseen(&self); }
    ";
    assert_eq!(names(source)?, ["Allow", "Class", "Refused"]);
    Ok(())
}

/// A keyword is no reference to the raw name it spells.
#[test]
fn a_keyword_is_no_reference_to_the_raw_name_it_spells() -> Fallible {
    let source = "pub struct Row { pub r#type: u8 }\npub fn r#match() {}\npub fn r#plain() {}";
    let surface = scan(
        source,
        "fn exercise() { match x { _ => plain() } Row { r#type: 0 }; }",
    )?;
    assert_eq!(surface.names(), ["Row", "plain", "r#match", "r#type"]);
    assert_eq!(surface.unreferenced(), ["r#match"]);
    Ok(())
}

/// A name only in a literal is unreferenced and one in a macro call is not.
#[test]
fn a_name_only_in_a_literal_is_unreferenced_and_one_in_a_macro_call_is_not() -> Fallible {
    let surface = scan(
        "pub struct Quoted;\npub struct Called;",
        r#"fn exercise() { println!("Quoted"); assert!(matches!(x, Called)); }"#,
    )?;
    assert_eq!(surface.unreferenced(), ["Quoted"]);
    Ok(())
}

/// Source the parser does not read is refused in either tree.
#[test]
fn source_the_parser_does_not_read_is_refused_in_either_tree() -> Fallible {
    for (tree, file, text) in [
        ("src", "lib.rs", "pub fn broken( {}"),
        ("src", "lib.rs", "pub struct"),
        ("tests", "consumer.rs", "fn open() {"),
    ] {
        let (result, bad) = fixture(|root| {
            plant(root, "pub struct Name;", "fn exercise() { Name; }")?;
            let bad = root.join(tree).join(file);
            fs::write(&bad, text)?;
            Ok((Surface::read(root, SWEEP), bad))
        })?;
        assert!(
            matches!(&result, Err(SweepError::Unsupported(path, _)) if *path == bad),
            "{text}: {result:?}"
        );
    }
    Ok(())
}

/// Module token and depth limits accept the bound and reject one more.
#[test]
fn module_token_and_depth_limits_accept_the_bound_and_reject_one_more() -> Fallible {
    // The file itself is the first module.
    assert!(names(&"mod m {}\n".repeat(255)).is_ok());
    let modules = names(&"mod m {}\n".repeat(256))
        .err()
        .ok_or("257 modules")?;
    assert!(
        modules
            .to_string()
            .ends_with("more than 256 inline modules")
    );

    let words = |count: usize| scan("pub struct A;", &"A ".repeat(count));
    assert!(words(262_144).is_ok());
    let tokens = words(262_145).err().ok_or("262145 tokens")?;
    assert!(tokens.to_string().ends_with("more than 262144 tokens"));

    let nested = |depth: usize| {
        let test = format!("{}A{}", "(".repeat(depth), ")".repeat(depth));
        scan("pub struct A;", &test)
    };
    assert!(nested(128).is_ok());
    let depth = nested(129).err().ok_or("129 brackets")?;
    assert!(depth.to_string().ends_with("more than 128 nested brackets"));
    let source = format!("const A: u8 = {}1{};", "(".repeat(128), ")".repeat(128));
    assert!(names(&source).is_ok());
    Ok(())
}

/// Public names in macro bodies and calls count.
#[test]
fn public_names_in_macro_bodies_and_calls_count() -> Fallible {
    let source = r#"
        macro_rules! role {
            ($name:ident) => {
                pub struct $name { pub width: u8, hidden: u8 }
                impl $name {
                    pub const LIMIT: u8 = 1;
                    pub const fn parse() {}
                    pub extern "C" fn exported() {}
                    pub(crate) fn internal() {}
                    fn private() {}
                }
                pub struct Pair(pub core::primitive::u8, pub u8);
                pub use other::thing;
            };
        }
        impl Plain { make! { pub fn in_impl() {} } }
        pub trait Open { make! { pub type InTrait; } }
        extern "C" { make! { pub static mut IN_BLOCK: u8; pub safe fn in_safe(); } }
        lazy! { pub static ref LAZY: u8 = 0; }
    "#;
    assert_eq!(
        names(source)?,
        [
            "IN_BLOCK", "InTrait", "LAZY", "LIMIT", "Open", "Pair", "exported", "in_impl",
            "in_safe", "parse", "width",
        ]
    );
    Ok(())
}

/// A public enum or trait in a macro is refused.
#[test]
fn a_public_enum_or_trait_in_a_macro_is_refused() -> Fallible {
    for body in [
        "pub enum $name { Allow }",
        "pub trait Open { fn decide(); }",
        "pub unsafe trait Open {}",
    ] {
        let source = format!("macro_rules! planted {{ ($name:ident) => {{ {body} }}; }}");
        let error = names(&source).err().ok_or(body)?;
        assert!(
            error
                .to_string()
                .ends_with("a public enum or trait in a macro"),
            "{body}: {error}"
        );
    }
    assert_eq!(
        names("make! { enum Private { Allow } pub fn seen() {} }")?,
        ["seen"]
    );
    Ok(())
}

/// A form the parser hands back unread is refused.
#[test]
fn a_form_the_parser_hands_back_unread_is_refused() -> Fallible {
    for source in [
        "pub const LATER: u8;",
        "impl Plain { pub fn later(); }",
        "pub trait Open { pub fn later(); }",
        "extern \"C\" { pub fn later() {} }",
    ] {
        let error = names(source).err().ok_or(source)?;
        assert!(
            error
                .to_string()
                .ends_with("an item the parser does not name"),
            "{source}: {error}"
        );
    }
    Ok(())
}

/// Lifetimes and documentation are no references.
#[test]
fn lifetimes_and_documentation_are_no_references() -> Fallible {
    let surface = scan(
        "pub fn a() {}\npub fn doc() {}\npub fn used() {}",
        "/// Text.\nfn exercise<'a>(x: &'a str) { used(); }",
    )?;
    assert_eq!(surface.unreferenced(), ["a", "doc"]);
    Ok(())
}

/// A sweep file that is not there is refused.
#[test]
fn a_sweep_file_that_is_not_there_is_refused() -> Fallible {
    let (result, missing) = fixture(|root| {
        plant(root, "pub struct Name;", "Name")?;
        let missing = root.join("tests").join("renamed.rs");
        Ok((Surface::read(root, "renamed.rs"), missing))
    })?;
    assert!(matches!(result, Err(SweepError::NoSource(path)) if path == missing));
    Ok(())
}

/// Requires whole identifiers at both ends.
#[test]
fn requires_whole_identifiers_at_both_ends() -> Fallible {
    let surface = scan(
        "pub struct Block;\npub struct Outcome;\npub struct Named;",
        "Named::value(BlockReason, InterceptorOutcome, outer_Block, Block2, Outcome_id)",
    )?;
    assert_eq!(surface.unreferenced(), ["Block", "Outcome"]);
    let exact = scan("pub struct Block;", "Block")?;
    assert_eq!(exact.unreferenced(), [""; 0]);
    Ok(())
}

/// Ignores the sweep file and comments, trailing and nested ones included.
#[test]
fn ignores_sweep_and_comments_including_trailing_and_nested_comments() -> Fallible {
    let surface = scan(
        "pub struct OnlyInSweep;\npub struct Line;\npub struct Tail;\npub struct Nested;\npub struct Used;",
        r#"// Line
           let url = "https://example.org"; // Tail
           /* comment
              /* nested */ Nested
           */ Used();
        "#,
    )?;
    assert_eq!(
        surface.unreferenced(),
        ["Line", "Nested", "OnlyInSweep", "Tail"]
    );
    Ok(())
}

/// Excludes only the named relative path.
#[test]
fn excludes_only_the_named_relative_path() -> Fallible {
    let surface = fixture(|root| {
        plant(root, "pub struct Used;", "fn smoke() {}")?;
        let nested = root.join("tests").join("nested");
        fs::create_dir(&nested)?;
        fs::write(nested.join(SWEEP), "Used")?;
        Ok(Surface::read(root, SWEEP)?)
    })?;
    assert_eq!(surface.unreferenced(), [""; 0]);
    Ok(())
}

/// An unreadable test file is reported by its path, even beside other tests.
#[test]
fn unreadable_test_file_reports_its_path_even_with_other_tests() -> Fallible {
    let (result, bad) = fixture(|root| {
        plant(root, "pub struct Name;", "Name")?;
        let bad = root.join("tests").join("bad.rs");
        fs::write(&bad, [0xff])?;
        Ok((Surface::read(root, SWEEP), bad))
    })?;
    let error = result.err().ok_or("an unreadable file")?;
    assert!(std::error::Error::source(&error).is_some());
    assert!(matches!(error, SweepError::Unreadable(path, _) if path == bad));
    Ok(())
}

/// The sweep file alone or empty test code is no test source.
#[test]
fn sweep_alone_or_empty_test_code_is_no_source() -> Fallible {
    for (test, remove) in [("", true), ("", false), ("// Name", false)] {
        let (result, tests) = fixture(|root| {
            plant(root, "pub struct Name;", test)?;
            let tests = root.join("tests");
            if remove {
                fs::remove_file(tests.join("consumer.rs"))?;
            }
            Ok((Surface::read(root, SWEEP), tests))
        })?;
        assert!(matches!(result, Err(SweepError::NoSource(path)) if path == tests));
    }
    Ok(())
}

/// Line limit includes the last line and rejects one more in either tree.
#[test]
fn line_limit_includes_the_last_line_and_rejects_one_more_in_either_tree() -> Fallible {
    let padding = "// padding\n".repeat(4095);
    let src = format!("{padding}pub struct Last;\n");
    let test = format!("{padding}Last\n");
    let surface = scan(&src, &test)?;
    assert_eq!(surface.names(), ["Last"]);
    assert_eq!(surface.unreferenced(), [""; 0]);

    for (tree, file) in [("src", "lib.rs"), ("tests", "consumer.rs")] {
        let (result, full) = fixture(|root| {
            plant(root, &src, &test)?;
            let full = root.join(tree).join(file);
            fs::write(&full, format!("{src}\n"))?;
            Ok((Surface::read(root, SWEEP), full))
        })?;
        assert!(matches!(
            result, Err(SweepError::BoundExceeded(path, "lines", 4096)) if path == full
        ));
    }
    Ok(())
}

/// Literal quotes do not hide the start of a comment.
#[test]
fn literal_quotes_do_not_hide_the_start_of_a_comment() -> Fallible {
    let surface = scan(
        "pub struct AfterChar;\npub struct AfterEscape;\npub struct AfterRaw;\npub struct Used;",
        r##"let quote = '"'; // AfterChar
            let escaped = '\"'; // AfterEscape
            let raw = r#"a quote " and // inside"#; // AfterRaw
            Used();"##,
    )?;
    assert_eq!(
        surface.unreferenced(),
        ["AfterChar", "AfterEscape", "AfterRaw"]
    );
    Ok(())
}
