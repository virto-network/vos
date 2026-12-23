//! What an enum of columns declares, read from its variants' and its own
//! attributes.

use std::collections::BTreeMap;

use syn::{Attribute, Data, DeriveInput, Error, Fields, Ident, Lit, Meta, Result, Variant};

/// The attributes that mean something to these derives; others are passed
/// over (`doc`, `default`).
const KNOWN: [&str; 4] = ["size", "mask_next_row", "row", "preprocessed_prefix"];

/// A variant: `size` columns side by side, the first at `offset`.
pub struct Column {
    pub ident: Ident,
    pub size: usize,
    pub offset: usize,
    pub mask_next_row: bool,
}

/// The columns an enum names, in the order they are committed.
pub struct Columns {
    pub ident: Ident,
    pub columns: Vec<Column>,
    /// The name of the row view, if one is asked for.
    pub row: Option<String>,
}

impl Columns {
    /// A main trace's columns.
    pub fn main(input: &DeriveInput) -> Result<Self> {
        let given = read(&input.attrs, &["row"])?;
        let row = given.get("row").map(text).transpose()?;
        Ok(Self {
            ident: input.ident.clone(),
            columns: variants(input)?,
            row,
        })
    }

    /// A preprocessed trace's columns, and what their ids start with.
    pub fn preprocessed(input: &DeriveInput) -> Result<(Self, String)> {
        let given = read(&input.attrs, &["preprocessed_prefix"])?;
        let prefix = given
            .get("preprocessed_prefix")
            .ok_or_else(|| Error::new_spanned(&input.ident, "no `preprocessed_prefix`"))?;
        let columns = Self {
            ident: input.ident.clone(),
            columns: variants(input)?,
            row: None,
        };
        Ok((columns, text(prefix)?))
    }

    /// How many columns there are, all variants' together.
    pub fn total(&self) -> usize {
        self.columns.iter().map(|column| column.size).sum()
    }
}

fn variants(input: &DeriveInput) -> Result<Vec<Column>> {
    let Data::Enum(columns) = &input.data else {
        return Err(Error::new_spanned(&input.ident, "columns are an enum's"));
    };
    let mut offset = 0;
    let mut read = Vec::new();
    for variant in &columns.variants {
        let column = column(variant, offset)?;
        offset += column.size;
        read.push(column);
    }
    Ok(read)
}

fn column(variant: &Variant, offset: usize) -> Result<Column> {
    if let Fields::Named(_) | Fields::Unnamed(_) = variant.fields {
        return Err(Error::new_spanned(variant, "a column carries no fields"));
    }
    let given = read(&variant.attrs, &["size", "mask_next_row"])?;
    let size = given
        .get("size")
        .ok_or_else(|| Error::new_spanned(variant, "no `size`"))?;
    let mask_next_row = match given.get("mask_next_row") {
        None => false,
        Some(Meta::Path(_)) => true,
        Some(meta) => return Err(Error::new_spanned(meta, "`mask_next_row` takes no value")),
    };
    Ok(Column {
        ident: variant.ident.clone(),
        size: count(size)?,
        offset,
        mask_next_row,
    })
}

/// The [`KNOWN`] attributes among `attrs`, by name: each at most once, and
/// only those that belong `here`.
fn read(attrs: &[Attribute], here: &[&str]) -> Result<BTreeMap<String, Meta>> {
    let mut given = BTreeMap::new();
    for attr in attrs {
        let name = attr.path.get_ident().map(Ident::to_string);
        let Some(name) = name.filter(|name| KNOWN.contains(&name.as_str())) else {
            continue;
        };
        if !here.contains(&name.as_str()) {
            return Err(Error::new_spanned(
                attr,
                format!("`{name}` is not for here"),
            ));
        }
        if given.insert(name.clone(), attr.parse_meta()?).is_some() {
            return Err(Error::new_spanned(attr, format!("`{name}` is given twice")));
        }
    }
    Ok(given)
}

/// The string in `name = "string"`.
fn text(meta: &Meta) -> Result<String> {
    match meta {
        Meta::NameValue(given) => match &given.lit {
            Lit::Str(string) => Ok(string.value()),
            other => Err(Error::new_spanned(other, "takes a string")),
        },
        _ => Err(Error::new_spanned(meta, "takes a string")),
    }
}

/// The number of columns in `name = number`, a byte's.
fn count(meta: &Meta) -> Result<usize> {
    let refused = || Error::new_spanned(meta, "takes how many columns, 1 to 255");
    let Meta::NameValue(given) = meta else {
        return Err(refused());
    };
    let Lit::Int(number) = &given.lit else {
        return Err(refused());
    };
    match number.base10_parse() {
        Ok(number @ 1u8..) => Ok(number.into()),
        _ => Err(refused()),
    }
}
