use std::collections::BTreeMap;

use poem_openapi::param::Query;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use sea_orm::{EntityTrait, QuerySelect};
use warpgate_common::{Tags, WarpgateError};
use warpgate_db_entities::{Role, Target, User};

use super::AdminContext;

#[derive(Enum, Clone, Copy)]
#[oai(rename_all = "snake_case")]
enum TagKind {
    Target,
    User,
    Role,
}

#[derive(Object, Debug, PartialEq, Eq)]
struct TagValueCount {
    value: String,
    count: u64,
}

#[derive(Object, Debug, PartialEq, Eq)]
struct TagKeyIndex {
    key: String,
    /// Objects carrying this key
    count: u64,
    /// The distinct non-empty values of the key
    values: Vec<TagValueCount>,
}

#[derive(ApiResponse)]
enum GetTagIndexResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TagKeyIndex>>),
}

fn index<'a>(all: impl IntoIterator<Item = &'a Tags>) -> Vec<TagKeyIndex> {
    let mut keys: BTreeMap<&str, (u64, BTreeMap<&str, u64>)> = BTreeMap::new();
    for (key, value) in all.into_iter().flat_map(Tags::iter) {
        let (count, values) = keys.entry(key).or_default();
        *count += 1;
        if !value.is_empty() {
            *values.entry(value).or_default() += 1;
        }
    }
    keys.into_iter()
        .map(|(key, (count, values))| TagKeyIndex {
            key: key.to_owned(),
            count,
            values: values
                .into_iter()
                .map(|(value, count)| TagValueCount {
                    value: value.to_owned(),
                    count,
                })
                .collect(),
        })
        .collect()
}

pub struct Api;

#[OpenApi]
impl Api {
    /// The tag keys in use on one kind of object, with their values and counts
    #[oai(path = "/tags", method = "get", operation_id = "get_tag_index")]
    async fn api_get_tag_index(
        &self,
        admin: AdminContext,
        kind: Query<TagKind>,
    ) -> Result<GetTagIndexResponse, WarpgateError> {
        // like the list endpoints, open to any administrator
        let db = &admin.services().db;
        let tags: Vec<Tags> = match *kind {
            TagKind::Target => {
                Target::Entity::find()
                    .select_only()
                    .column(Target::Column::Tags)
                    .into_tuple()
                    .all(db)
                    .await?
            }
            TagKind::User => {
                User::Entity::find()
                    .select_only()
                    .column(User::Column::Tags)
                    .into_tuple()
                    .all(db)
                    .await?
            }
            TagKind::Role => {
                Role::Entity::find()
                    .select_only()
                    .column(Role::Column::Tags)
                    .into_tuple()
                    .all(db)
                    .await?
            }
        };
        Ok(GetTagIndexResponse::Ok(Json(index(&tags))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(texts: &[&str]) -> Tags {
        Tags::parse(texts.iter().copied()).unwrap()
    }

    #[test]
    fn counts_keys_and_distinct_values() {
        let all = [
            tags(&["env:prod", "pci"]),
            tags(&["env:dev"]),
            tags(&["env:prod"]),
            tags(&[]),
        ];
        let value = |value: &str, count| TagValueCount {
            value: value.into(),
            count,
        };
        assert_eq!(
            index(&all),
            vec![
                TagKeyIndex {
                    key: "env".into(),
                    count: 3,
                    values: vec![value("dev", 1), value("prod", 2)],
                },
                TagKeyIndex {
                    key: "pci".into(),
                    count: 1,
                    values: vec![],
                },
            ]
        );
    }

    #[test]
    fn orders_keys_and_values_whatever_the_input_order() {
        let forward = [tags(&["b:2", "a:z"]), tags(&["b:1", "a:y"])];
        let backward = [tags(&["b:1", "a:y"]), tags(&["a:z", "b:2"])];
        let keys = |all: &[Tags]| {
            index(all)
                .into_iter()
                .map(|e| (e.key, e.values.into_iter().map(|v| v.value).collect()))
                .collect::<Vec<(String, Vec<String>)>>()
        };
        assert_eq!(keys(&forward), keys(&backward));
        assert_eq!(
            keys(&forward),
            vec![
                ("a".to_string(), vec!["y".to_string(), "z".to_string()]),
                ("b".to_string(), vec!["1".to_string(), "2".to_string()]),
            ]
        );
    }
}
