use sitecmd_runtime::core::scan_types::Category;

pub(crate) fn parse_positive_seconds(value: &str, option: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|&seconds| seconds > 0)
        .ok_or_else(|| format!("{option} must be a positive whole number of seconds."))
}

pub(crate) fn parse_category(value: &str, option: &str) -> Result<Category, String> {
    value.trim().to_ascii_lowercase().parse().map_err(|_| {
        let form = if option == "--categories" {
            "a comma-separated list of category keys"
        } else {
            "a category key"
        };
        format!(
            "{option} must be {form}. Choose from {}.",
            Category::ALL.map(Category::key).join(", ")
        )
    })
}

pub(crate) fn parse_categories(value: &str) -> Result<Vec<Category>, String> {
    let mut categories = Vec::new();
    for raw in value.split(',') {
        let category = parse_category(raw, "--categories")?;
        if !categories.contains(&category) {
            categories.push(category);
        }
    }
    Ok(categories)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_must_be_positive() {
        assert_eq!(parse_positive_seconds("1", "--timeout"), Ok(1));
        assert!(parse_positive_seconds("0", "--timeout").is_err());
        assert!(parse_positive_seconds("soon", "--timeout").is_err());
    }

    #[test]
    fn categories_are_normalized_deduplicated_and_allowlisted() {
        assert_eq!(
            parse_categories("SEO, security,seo"),
            Ok(vec![Category::Seo, Category::Security])
        );
        assert!(parse_categories("").is_err());
        assert!(parse_categories("security,typo").is_err());
        assert_eq!(
            parse_category(" Typo ", "--category"),
            Err(format!(
                "--category must be a category key. Choose from {}.",
                Category::ALL.map(Category::key).join(", ")
            ))
        );
    }
}
