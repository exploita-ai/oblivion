//! The RAM and processors of one Safe's VM. A Safe without its own choice
//! uses the controller's default; a choice applies when the Safe next opens.
use serde::{Deserialize, Serialize};

/// Below this a Safe's Debian, its tools and one agent no longer fit.
pub const MIN_MEMORY_MIB: u32 = 1024;
/// The largest Safe VM the controller starts.
pub const MAX_MEMORY_MIB: u32 = 32768;
pub const MAX_CPUS: u8 = 16;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub memory_mib: u32,
    pub cpus: u8,
}

impl Resources {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.memory_mib)
            || !(1..=MAX_CPUS).contains(&self.cpus)
        {
            return Err("invalid_safe_resources");
        }
        Ok(())
    }

    /// Whether this computer's controller can start a Safe this large.
    pub fn fits(&self, maximum: &Self) -> bool {
        self.memory_mib <= maximum.memory_mib && self.cpus <= maximum.cpus
    }
}

/// What a Safe gets without its own choice, and the most it may get here.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub default: Resources,
    pub maximum: Resources,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub id: String,
    pub resources: Resources,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_safe_gets_at_least_one_gib_and_one_processor_and_at_most_the_largest_vm() {
        for (memory_mib, cpus, valid) in [
            (1024, 1, true),
            (32768, 16, true),
            (1023, 2, false),
            (32769, 2, false),
            (2048, 0, false),
            (2048, 17, false),
        ] {
            assert_eq!(Resources { memory_mib, cpus }.validate().is_ok(), valid);
        }
        let maximum = Resources { memory_mib: 13824, cpus: 4 };
        assert!(Resources { memory_mib: 13824, cpus: 4 }.fits(&maximum));
        assert!(!Resources { memory_mib: 14080, cpus: 4 }.fits(&maximum));
        assert!(!Resources { memory_mib: 2048, cpus: 5 }.fits(&maximum));
    }

    #[test]
    fn a_change_names_one_safe_and_both_values() {
        let change: Change = serde_json::from_str(
            r#"{"id":"0123456789abcdef0123456789abcdef","resources":{"memory_mib":4096,"cpus":4}}"#,
        )
        .unwrap();
        assert_eq!(change.resources, Resources { memory_mib: 4096, cpus: 4 });
        assert!(serde_json::from_str::<Change>(r#"{"id":"x","resources":{"memory_mib":4096}}"#).is_err());
        assert!(serde_json::from_str::<Resources>(r#"{"memory_mib":4096,"cpus":4,"swap":1}"#).is_err());
    }
}
