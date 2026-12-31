use std::collections::HashMap;
use std::fmt::Debug;
use std::ops::DerefMut;

use serde::Serialize;
use tracing::field::Visit;
use tracing_core::Field;

pub type SerializedRecordValuesInner = HashMap<&'static str, String>;

#[derive(Serialize, Debug)]
pub struct SerializedRecordValues(SerializedRecordValuesInner);

impl SerializedRecordValues {
    pub fn new() -> Self {
        Self(HashMap::new())
    }

    pub fn into_values(self) -> SerializedRecordValuesInner {
        self.0
    }
}

impl std::ops::Deref for SerializedRecordValues {
    type Target = SerializedRecordValuesInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SerializedRecordValues {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

pub struct RecordVisitor<'a> {
    values: &'a mut SerializedRecordValues,
}

impl<'a> RecordVisitor<'a> {
    pub const fn new(values: &'a mut SerializedRecordValues) -> Self {
        Self { values }
    }

    fn insert(&mut self, field: &Field, value: String) {
        // The log outputs store the tracing target under this key
        debug_assert_ne!(
            field.name(),
            "target",
            "`target` is reserved, use `target_name` for the name of a Warpgate target"
        );
        self.values.insert(field.name(), value);
    }
}

impl Visit for RecordVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.insert(field, format!("{value:?}"));
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use tracing_subscriber::layer::SubscriberExt;

    use crate::logging::layer::ValuesLogLayer;

    #[test]
    #[should_panic(expected = "`target` is reserved")]
    fn a_field_named_target_is_refused() {
        let subscriber = tracing_subscriber::registry().with(ValuesLogLayer::new(|_, _| ()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target = "a-target", "event");
        });
    }
}
