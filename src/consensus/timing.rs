//! Local liveness settings. They never select voters, keys or thresholds.
use commonware_consensus::simplex::{SkipBudget, SkipPolicy};
use serde::Serialize;
use std::{str::FromStr, time::Duration};

/// Local dial scheduling for the running validator. Bootstrap uses Standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerProfile {
    #[default]
    Standard,
    Responsive,
    /// Use one deterministic dialer per pair in a fixed committee.
    Directed,
    /// Use the responsive schedule with the same fixed-committee assignment.
    #[serde(rename = "directed-responsive")]
    DirectedResponsive,
}

impl FromStr for PeerProfile {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "standard" => Ok(Self::Standard),
            "responsive" => Ok(Self::Responsive),
            "directed" => Ok(Self::Directed),
            "directed-responsive" => Ok(Self::DirectedResponsive),
            _ => anyhow::bail!(
                "expected --peer-profile standard, responsive, directed or directed-responsive"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PeerSettings {
    profile: PeerProfile,
    dial_frequency_ms: u128,
    reservation_cooldown_ms: u128,
}

impl PeerProfile {
    pub(super) fn directed(self) -> bool {
        matches!(self, Self::Directed | Self::DirectedResponsive)
    }

    pub(super) fn configure<U: commonware_stream::Upgrader>(
        self,
        config: &mut commonware_p2p::authenticated::lookup::Config<U>,
    ) -> PeerSettings {
        match self {
            // Bound the wait for the initial peer set on non-loopback networks.
            Self::Standard | Self::Directed if !config.listen.ip().is_loopback() => {
                config.peer_connection_cooldown = Duration::from_secs(5);
            }
            Self::Standard | Self::Directed => {}
            Self::Responsive | Self::DirectedResponsive => {
                // A failed outbound attempt also delays an inbound reservation.
                // Shorten that wait without changing handshake admission limits.
                config.peer_connection_cooldown = Duration::from_secs(1);
                config.dial_frequency = Duration::from_millis(250);
            }
        }
        PeerSettings {
            profile: self,
            dial_frequency_ms: config.dial_frequency.as_millis(),
            reservation_cooldown_ms: config.peer_connection_cooldown.as_millis(),
        }
    }
}

/// Local timeouts for standard operation, low-latency LANs or wide-area links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SimplexProfile {
    #[default]
    Standard,
    Lan,
    Wan,
}

impl FromStr for SimplexProfile {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "standard" => Ok(Self::Standard),
            "lan" => Ok(Self::Lan),
            "wan" => Ok(Self::Wan),
            _ => anyhow::bail!("expected --simplex-profile standard, lan or wan"),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Timing {
    pub leader: Duration,
    pub certification: Duration,
    pub retry: Duration,
    pub skip: SkipPolicy,
}

impl SimplexProfile {
    pub(super) fn timing(self) -> Timing {
        match self {
            Self::Standard => Timing {
                leader: Duration::from_secs(2),
                certification: Duration::from_secs(4),
                retry: Duration::from_secs(1),
                skip: SkipPolicy::Disabled,
            },
            Self::Lan => Timing {
                // Leave room for the 350 ms idle proposal interval and for
                // network and execution time before voting to nullify.
                leader: Duration::from_millis(800),
                certification: Duration::from_millis(1800),
                retry: Duration::from_millis(400),
                skip: SkipPolicy::Enabled {
                    timeout: Duration::from_millis(2500),
                    budget: SkipBudget::Participants,
                },
            },
            Self::Wan => {
                // Preserve the standard deadlines for responsive leaders. Allow
                // a full certification window plus one retry before inactivity
                // can trigger an early vote to abandon a subsequent view.
                let standard = Self::Standard.timing();
                Timing {
                    skip: SkipPolicy::Enabled {
                        timeout: standard.certification + standard.retry,
                        budget: SkipBudget::Participants,
                    },
                    ..standard
                }
            }
        }
    }

    pub(super) fn status(self) -> serde_json::Value {
        let t = self.timing();
        let inactivity = match t.skip {
            SkipPolicy::Disabled => None,
            SkipPolicy::Enabled { timeout, .. } => Some(timeout.as_millis()),
        };
        serde_json::json!({
            "profile": self,
            "leaderTimeoutMs": t.leader.as_millis(),
            "certificationTimeoutMs": t.certification.as_millis(),
            "timeoutRetryMs": t.retry.as_millis(),
            "inactivityTimeoutMs": inactivity,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_preserves_the_original_deadlines_and_disables_skipping() {
        let profile = SimplexProfile::default();
        assert_eq!("standard".parse::<SimplexProfile>().unwrap(), profile);
        let timers = profile.timing();
        assert_eq!(timers.leader, Duration::from_secs(2));
        assert_eq!(timers.certification, Duration::from_secs(4));
        assert_eq!(timers.retry, Duration::from_secs(1));
        assert!(matches!(timers.skip, SkipPolicy::Disabled));
        assert!(profile.status()["inactivityTimeoutMs"].is_null());
        assert!("".parse::<SimplexProfile>().is_err());
        assert!("fast".parse::<SimplexProfile>().is_err());
    }

    #[test]
    fn lan_meets_simplex_deadline_and_skip_budget_constraints() {
        let profile = "lan".parse::<SimplexProfile>().unwrap();
        let timers = profile.timing();
        assert!(timers.leader > super::super::application::IDLE_INTERVAL);
        assert!(timers.leader < SimplexProfile::Standard.timing().leader);
        assert!(timers.certification > timers.leader);
        assert!(!timers.retry.is_zero());
        let SkipPolicy::Enabled {
            timeout,
            budget: SkipBudget::Participants,
        } = timers.skip
        else {
            panic!("expected a participant-bounded skip policy");
        };
        assert!(timeout > timers.certification.max(timers.retry));
        assert_eq!(
            profile.status()["inactivityTimeoutMs"],
            timeout.as_millis() as u64
        );
    }

    #[test]
    fn wan_preserves_standard_deadlines_with_bounded_inactivity_skips() {
        let profile = "wan".parse::<SimplexProfile>().unwrap();
        let timers = profile.timing();
        let standard = SimplexProfile::Standard.timing();
        assert_eq!(timers.leader, standard.leader);
        assert_eq!(timers.certification, standard.certification);
        assert_eq!(timers.retry, standard.retry);
        let SkipPolicy::Enabled {
            timeout,
            budget: SkipBudget::Participants,
        } = timers.skip
        else {
            panic!("expected a participant-bounded skip policy");
        };
        assert!(timeout > timers.certification.max(timers.retry));
        assert_eq!(
            profile.status(),
            serde_json::json!({
                "profile": "wan",
                "leaderTimeoutMs": 2000,
                "certificationTimeoutMs": 4000,
                "timeoutRetryMs": 1000,
                "inactivityTimeoutMs": 5000,
            })
        );
    }
}
