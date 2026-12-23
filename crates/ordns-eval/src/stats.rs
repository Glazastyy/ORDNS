//! Percentiles, and confidence intervals by bootstrap.

use rand_core::{OsRng, RngCore};

pub fn below(n: usize) -> usize {
    (OsRng.next_u64() % n as u64) as usize
}

pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    sorted[((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len()) - 1]
}

/// `(estimate, low, high)`: 95 % percentile bootstrap, resampling `items`.
pub fn bootstrap<T: Clone>(items: &[T], f: impl Fn(&[T]) -> f64) -> (f64, f64, f64) {
    let mut v: Vec<f64> = (0..1000)
        .map(|_| f(&(0..items.len()).map(|_| items[below(items.len())].clone()).collect::<Vec<_>>()))
        .filter(|x| x.is_finite())
        .collect();
    v.sort_by(f64::total_cmp);
    (f(items), percentile(&v, 0.025), percentile(&v, 0.975))
}

/// Probability that a positive scores above a negative: 0.5 is guessing.
pub fn auc(pos: &[f64], neg: &[f64]) -> f64 {
    let wins = |p: &f64| -> f64 {
        neg.iter()
            .map(|n| {
                if p > n {
                    1.0
                } else if p == n {
                    0.5
                } else {
                    0.0
                }
            })
            .sum()
    };
    pos.iter().map(wins).sum::<f64>() / (pos.len() * neg.len()) as f64
}

/// Largest TPR - FPR over all thresholds of "score at least x".
pub fn advantage(pos: &[f64], neg: &[f64]) -> f64 {
    let rate = |v: &[f64], x: f64| v.iter().filter(|y| **y >= x).count() as f64 / v.len() as f64;
    pos.iter().chain(neg).map(|x| rate(pos, *x) - rate(neg, *x)).fold(0.0, f64::max)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_values() {
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!((percentile(&v, 0.5), percentile(&v, 0.99)), (50.0, 99.0));
        assert_eq!((auc(&[2.0], &[1.0]), auc(&[1.0], &[1.0]), auc(&[0.0], &[1.0])), (1.0, 0.5, 0.0));
        assert_eq!(advantage(&[2.0, 3.0], &[0.0, 1.0]), 1.0);
        assert_eq!(advantage(&[1.0, 2.0], &[1.0, 2.0]), 0.0);
        let (m, lo, hi) = bootstrap(&v, |x| x.iter().sum::<f64>() / x.len() as f64);
        assert!(m == 50.5 && lo > 40.0 && hi < 61.0);
    }
}
