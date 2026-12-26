//! What a struct of columns declares, read from its fields and attributes.

use syn::parse::{Parse, ParseStream};
use syn::{
    Attribute, Data, DeriveInput, Error, Expr, ExprLit, Fields, GenericParam, Ident, Lit, LitStr,
    Path, Result, Token, Type, Visibility,
};

/// A struct's columns, in the order they are committed.
pub struct Declared {
    /// The struct.
    pub ident: Ident,
    pub vis: Visibility,
    /// The enum that names its columns.
    pub names: Ident,
    /// What the columns' ids start with: those fixed before a run.
    pub ids: Option<String>,
    pub fields: Vec<Field>,
}

/// A field: columns side by side.
pub struct Field {
    pub ident: Ident,
    pub vis: Visibility,
    /// The enum's variant for it.
    pub variant: Ident,
    pub kind: Kind,
    pub next_row: bool,
}

pub enum Kind {
    /// As many columns as its lengths' product, the lengths of its type's
    /// arrays, the outermost first: none for a single column.
    Columns(Vec<usize>),
    /// Those of another struct, named by the enum.
    Group(Ident),
}

/// `#[columns(Name)]`, with `ids = "prefix"` after it where they have ids.
struct Named {
    names: Ident,
    ids: Option<String>,
}

impl Parse for Named {
    fn parse(input: ParseStream) -> Result<Self> {
        let names = input.parse()?;
        let mut ids = None;
        if input.parse::<Option<Token![,]>>()?.is_some() {
            let key: Ident = input.parse()?;
            if key != "ids" {
                return Err(Error::new_spanned(key, "takes `ids = \"prefix\"`"));
            }
            input.parse::<Token![=]>()?;
            ids = Some(input.parse::<LitStr>()?.value());
        }
        Ok(Self { names, ids })
    }
}

impl Declared {
    pub fn read(input: &DeriveInput) -> Result<Self> {
        let refused = |what| Err(Error::new_spanned(&input.ident, what));
        let Data::Struct(columns) = &input.data else {
            return refused("columns are a struct's fields");
        };
        let Fields::Named(fields) = &columns.fields else {
            return refused("columns are named fields");
        };
        let value = match input.generics.params.first() {
            Some(GenericParam::Type(value)) if input.generics.params.len() == 1 => &value.ident,
            _ => return refused("takes one parameter, the type of a column's value"),
        };
        if let Some(attr) = attribute(&input.attrs, "next_row")? {
            let what = "marks a field, read at the next row as well";
            return Err(Error::new_spanned(attr, what));
        }
        let Some(named) = attribute(&input.attrs, "columns")? else {
            return refused("no `#[columns(Name)]`, the enum that names them");
        };
        let Named { names, ids } = named.parse_args()?;
        let fields = fields.named.iter().map(|given| field(given, value));
        let fields = fields.collect::<Result<Vec<_>>>()?;
        if fields.is_empty() {
            return refused("has no column: a chip with none takes `NoColumn`");
        }
        let plain = |field: &&Field| !field.next_row && matches!(field.kind, Kind::Columns(_));
        if let (Some(_), Some(field)) = (&ids, fields.iter().find(|field| !plain(field))) {
            let what = "a column with an id is its struct's own, read at the row alone";
            return Err(Error::new_spanned(&field.ident, what));
        }
        Ok(Self {
            ident: input.ident.clone(),
            vis: input.vis.clone(),
            names,
            ids,
            fields,
        })
    }
}

fn field(field: &syn::Field, value: &Ident) -> Result<Field> {
    let ident = field.ident.clone().expect("a named field");
    let next_row = attribute(&field.attrs, "next_row")?;
    if let Some(attr) = next_row.filter(|attr| !attr.tokens.is_empty()) {
        return Err(Error::new_spanned(attr, "`next_row` takes no value"));
    }
    let kind = match attribute(&field.attrs, "columns")? {
        Some(group) => Kind::Group(group.parse_args()?),
        None => Kind::Columns(shape(&field.ty, value)?),
    };
    let variant = syn::parse_str::<Ident>(&pascal(&ident.to_string()));
    let mut variant = variant.map_err(|_| Error::new_spanned(&ident, "names no variant"))?;
    variant.set_span(ident.span());
    Ok(Field {
        variant,
        vis: field.vis.clone(),
        kind,
        next_row: next_row.is_some(),
        ident,
    })
}

/// The one `#[name]` among `attrs`, if there is one.
fn attribute<'a>(attrs: &'a [Attribute], name: &str) -> Result<Option<&'a Attribute>> {
    let mut given = attrs.iter().filter(|attr| attr.path.is_ident(name));
    let first = given.next();
    match given.next() {
        None => Ok(first),
        Some(twice) => Err(Error::new_spanned(twice, "given twice")),
    }
}

/// The lengths in `ty`: `value`, or an array of columns.
fn shape(ty: &Type, value: &Ident) -> Result<Vec<usize>> {
    match ty {
        Type::Path(path) if path.qself.is_none() && is(&path.path, value) => Ok(Vec::new()),
        Type::Array(array) => {
            let mut lengths = vec![length(&array.len)?];
            lengths.extend(shape(&array.elem, value)?);
            Ok(lengths)
        }
        _ => {
            let what = format!(
                "a column is `{value}`, more of them an array, and another struct's \
                 take `#[columns(Name)]`, the enum that names them"
            );
            Err(Error::new_spanned(ty, what))
        }
    }
}

fn is(path: &Path, ident: &Ident) -> bool {
    path.get_ident() == Some(ident)
}

/// An array's length, a number: the ids, and what an enum's variant stands
/// for, are written out with it.
fn length(len: &Expr) -> Result<usize> {
    let number = match len {
        Expr::Lit(ExprLit {
            lit: Lit::Int(number),
            ..
        }) => number.base10_parse().ok(),
        _ => None,
    };
    number
        .filter(|&number| number > 0)
        .ok_or_else(|| Error::new_spanned(len, "takes how many columns, a number from 1"))
}

/// `val_b` as a variant: `ValB`.
fn pascal(field: &str) -> String {
    let words = field.split('_').filter(|word| !word.is_empty());
    words
        .flat_map(|word| {
            let mut letters = word.chars();
            let first = letters.next().map(|first| first.to_uppercase());
            first.into_iter().flatten().chain(letters)
        })
        .collect()
}
