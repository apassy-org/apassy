use serde_json::Value;

pub fn assert_shape(actual: &Value, expected: &Value, key: &str) {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => {
            assert_eq!(actual.len(), expected.len(), "{key}: {actual:?}");
            for (field, shape) in expected {
                let key = format!("{key}.{field}");
                assert_shape(
                    actual.get(field).unwrap_or_else(|| panic!("Missing {key}")),
                    shape,
                    &key,
                );
            }
        }
        (Value::Array(actual), Value::Array(expected)) => {
            assert_eq!(actual.len(), expected.len(), "{key}: {actual:?}");
            for (index, (value, shape)) in actual.iter().zip(expected).enumerate() {
                assert_shape(value, shape, &format!("{key}[{index}]"));
            }
        }
        (Value::String(_), Value::String(_))
        | (Value::Number(_), Value::Number(_))
        | (Value::Bool(_), Value::Bool(_))
        | (Value::Null, Value::Null) => {}
        _ => panic!("{key}: expected the shape of {expected}, got {actual}"),
    }
}
