// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
//
// Reads a struct of an input only from its object form.
//
// Next to the object form (a JSON object, a TOML table) serde_derive also accepts a struct by
// position: a sequence whose elements fill the fields one after the other. It has no field names,
// so `deny_unknown_fields` has no effect there, and `toml` drops surplus elements in silence. So
// every struct in an input from outside is read through this module: a field with
// `deserialize_with` (`object`, `optional_object`, `objects`), the root as `Object`.

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};

/// A `T` that was read from the object form: the field is private, and only `Deserialize` builds
/// the value.
pub(crate) struct Object<T>(T);

impl<T> Object<T> {
    /// The value that was read.
    pub(crate) fn into_inner(self) -> T {
        self.0
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_map(ObjectVisitor(PhantomData))
            .map(Object)
    }
}

/// Takes only a map and hands it to the derived deserializer of `T`.
///
/// Every other form is refused, the sequence included. `serde_json` checks that itself in
/// `deserialize_map`. `toml` passes on to `deserialize_any`, which calls the method for the form it
/// found, and the default of that method in `Visitor` refuses with `invalid type`.
struct ObjectVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map of named fields")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map))
    }
}

/// `deserialize_with` for a field that is a struct.
pub(crate) fn object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Object::deserialize(deserializer).map(|Object(value)| value)
}

/// `deserialize_with` for a field that is an `Option`; `null` is `None`. The field also needs
/// `#[serde(default)]`: with `deserialize_with` serde_derive otherwise makes a missing field an
/// error.
pub(crate) fn optional_object<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<Object<T>>::deserialize(deserializer).map(|value| value.map(|Object(value)| value))
}

/// `deserialize_with` for a sequence of structs: it stays a sequence, and each element must be an
/// object.
pub(crate) fn objects<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Vec::<Object<T>>::deserialize(deserializer)
        .map(|items| items.into_iter().map(|Object(value)| value).collect())
}
