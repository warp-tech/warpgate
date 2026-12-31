use std::cmp::Ordering;

/// Orders display names the way a person reads them: `web2` before `web10`,
/// ignoring case. Names that differ only in case or whitespace compare equal
/// naturally, so their spelling breaks the tie and the order stays total.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    natord::compare_ignore_case(a, b).then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    use super::natural_cmp;

    #[test]
    fn orders_numbers_by_value_and_ignores_case() {
        let mut names = ["web10", "Web2", "web2", "db", "web 2", "DB1"];
        names.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(names, ["db", "DB1", "Web2", "web 2", "web2", "web10"]);
    }
}
