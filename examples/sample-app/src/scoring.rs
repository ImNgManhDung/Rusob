pub trait ScorePolicy {
    fn compute_bonus(&self, base: i32) -> i32;
}

pub enum LicenseKind {
    Trial,
    Standard,
    Enterprise,
}

struct SecretWeights<'a> {
    tag: &'a str,
    factor: f64,
}

impl<'a> ScorePolicy for SecretWeights<'a> {
    fn compute_bonus(&self, base: i32) -> i32 {
        let scaled = (base as f64) * self.factor;
        let bonus = scaled as i32;
        if !self.tag.is_empty() && bonus > 0 {
            bonus + 10
        } else {
            0
        }
    }
}

pub fn apply_weighted_policy<T: Copy + Into<i32>>(raw_item: T) -> i32 {
    let weights = SecretWeights {
        tag: "WEIGHT_TAG_V2_🔐",
        factor: 1.5f64,
    };
    let transform_closure = |v: i32| v + weights.compute_bonus(v);
    transform_closure(raw_item.into())
}
