use crate::{
    baseline::{BASELINE_VERSION, Snapshot},
    collector,
    model::ModelProvider,
    report::{Advisory, Report},
};
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    SshHardening,
    KernelHardening,
    FilePermissions,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    EffectiveSshConfig,
    KernelSysctl,
    FileMetadata,
}

#[derive(Debug, Serialize)]
pub struct AssessmentCategory {
    pub category: Category,
    pub strategy: Strategy,
}

pub const CATALOG: &[AssessmentCategory] = &[
    AssessmentCategory {
        category: Category::SshHardening,
        strategy: Strategy::EffectiveSshConfig,
    },
    AssessmentCategory {
        category: Category::KernelHardening,
        strategy: Strategy::KernelSysctl,
    },
    AssessmentCategory {
        category: Category::FilePermissions,
        strategy: Strategy::FileMetadata,
    },
];

#[derive(Default)]
pub struct AssessmentPlan {
    selection: Option<Vec<Category>>,
}

impl AssessmentPlan {
    pub fn new(selection: Option<Vec<Category>>) -> Option<Self> {
        if selection.as_ref().is_some_and(Vec::is_empty) {
            return None;
        }
        Some(Self { selection })
    }

    pub fn entries(&self) -> impl Iterator<Item = &'static AssessmentCategory> {
        CATALOG.iter().filter(|entry| {
            self.selection
                .as_ref()
                .is_none_or(|selected| selected.contains(&entry.category))
        })
    }

    pub fn uses(&self, strategy: Strategy) -> bool {
        self.entries().any(|entry| entry.strategy == strategy)
    }
}

pub(crate) async fn assess(
    plan: &AssessmentPlan,
    snapshot: Option<Snapshot>,
    model: Option<&dyn ModelProvider>,
) -> io::Result<Report> {
    let snapshot = match snapshot {
        Some(snapshot) => snapshot,
        None => collector::collect_for(plan).await?,
    };
    let findings: Vec<_> = plan
        .entries()
        .flat_map(|entry| crate::baseline::evaluate_category(entry.category, &snapshot))
        .collect();
    let advisory = match model {
        Some(provider) => {
            let model = provider.model_name().to_owned();
            match provider.summarize(&findings).await {
                Ok(text) => Advisory::Completed { model, text },
                Err(error) => Advisory::Failed { model, error },
            }
        }
        None => Advisory::Disabled,
    };
    Ok(Report {
        baseline_version: BASELINE_VERSION,
        findings,
        model: advisory,
    })
}
