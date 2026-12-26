//! In-memory planning for a caller-scoped task snapshot. Days share a caller-chosen
//! origin. A task occupies [start, finish), so a zero-day task is a milestone.
//! Due days are planned finishes used only for previews. No dates are persisted.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_NODES: usize = 10_000;
pub const MAX_EDGES: usize = 50_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Task {
    pub id: i64,
    pub duration_days: u32,
    pub due_day: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DependencyKind {
    FinishToStart,
    StartToStart,
    FinishToFinish,
    StartToFinish,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dependency {
    pub predecessor: i64,
    pub successor: i64,
    pub kind: DependencyKind,
    /// Minimum separation between the named endpoints. Negative values allow overlap.
    pub lag_days: i32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DagError {
    TooManyNodes,
    TooManyEdges,
    InvalidTaskId(i64),
    DuplicateTask(i64),
    UnknownTask(i64),
    /// A directed cycle, repeating the first task at the end.
    Cycle(Vec<i64>),
    Overflow,
    DueBeforeMinimum {
        task_id: i64,
        minimum_day: i64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskTiming {
    pub earliest_start: i64,
    pub earliest_finish: i64,
    pub latest_start: i64,
    pub latest_finish: i64,
    pub slack_days: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Schedule {
    pub duration_days: i64,
    /// One chain of binding constraints. Equal finish bounds and project ends
    /// prefer the larger task ID. All critical tasks have zero slack.
    pub critical_path: Vec<i64>,
    pub timings: BTreeMap<i64, TaskTiming>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DueDateShift {
    pub task_id: i64,
    pub old_due_day: i64,
    pub new_due_day: i64,
}

// Normalize all four relations to finish(successor) >= finish(predecessor) + offset.
#[derive(Debug)]
struct Constraint {
    predecessor: i64,
    offset: i64,
}

impl Dependency {
    fn constraint(self, from: Task, to: Task) -> Result<Constraint, DagError> {
        use DependencyKind::*;
        let source = match self.kind {
            StartToStart | StartToFinish => i64::from(from.duration_days),
            FinishToStart | FinishToFinish => 0,
        };
        let target = match self.kind {
            FinishToStart | StartToStart => i64::from(to.duration_days),
            FinishToFinish | StartToFinish => 0,
        };
        let offset = i64::from(self.lag_days)
            .checked_sub(source)
            .and_then(|days| days.checked_add(target))
            .ok_or(DagError::Overflow)?;
        Ok(Constraint {
            predecessor: from.id,
            offset,
        })
    }
}

#[derive(Debug)]
struct Node {
    task: Task,
    incoming: Vec<Constraint>,
    successors: Vec<i64>,
}

impl Node {
    // Include the ID in comparisons so equal bounds choose the same driver
    // regardless of input order.
    fn minimum_finish(
        &self,
        finishes: &BTreeMap<i64, i64>,
    ) -> Result<Option<(i64, i64)>, DagError> {
        let mut bound = None;
        for edge in &self.incoming {
            let day = finishes
                .get(&edge.predecessor)
                .ok_or(DagError::UnknownTask(edge.predecessor))?
                .checked_add(edge.offset)
                .ok_or(DagError::Overflow)?;
            bound = bound.max(Some((day, edge.predecessor)));
        }
        Ok(bound)
    }
}

#[derive(Debug)]
pub struct TaskDependencyDag {
    nodes: BTreeMap<i64, Node>,
    order: Vec<i64>,
}

impl TaskDependencyDag {
    /// Validate before scheduling. Parallel edges count toward the cap and
    /// impose simultaneous constraints, even when their endpoints coincide.
    pub fn new(tasks: &[Task], dependencies: &[Dependency]) -> Result<Self, DagError> {
        if tasks.len() > MAX_NODES {
            return Err(DagError::TooManyNodes);
        }
        if dependencies.len() > MAX_EDGES {
            return Err(DagError::TooManyEdges);
        }
        let mut nodes = BTreeMap::new();
        for &task in tasks {
            if task.id <= 0 {
                return Err(DagError::InvalidTaskId(task.id));
            }
            let node = Node {
                task,
                incoming: Vec::new(),
                successors: Vec::new(),
            };
            if nodes.insert(task.id, node).is_some() {
                return Err(DagError::DuplicateTask(task.id));
            }
        }
        for edge in dependencies {
            let from = nodes
                .get_mut(&edge.predecessor)
                .ok_or(DagError::UnknownTask(edge.predecessor))?;
            from.successors.push(edge.successor);
            let predecessor = from.task;
            let to = nodes
                .get_mut(&edge.successor)
                .ok_or(DagError::UnknownTask(edge.successor))?;
            to.incoming.push(edge.constraint(predecessor, to.task)?);
        }
        let order = kahn_order(&nodes)?;
        Ok(Self { nodes, order })
    }

    /// The smallest ready task ID is always selected first.
    pub fn topological_order(&self) -> &[i64] {
        &self.order
    }

    fn node(&self, id: i64) -> Result<&Node, DagError> {
        self.nodes.get(&id).ok_or(DagError::UnknownTask(id))
    }

    /// Start no earlier than day zero. Every task, including a nonterminal
    /// predecessor, must finish by the project end.
    pub fn critical_path(&self) -> Result<Schedule, DagError> {
        let mut earliest = BTreeMap::new();
        let mut driver = BTreeMap::new();
        let mut end = None;
        for &id in &self.order {
            let node = self.node(id)?;
            let mut finish = i64::from(node.task.duration_days);
            if let Some((day, predecessor)) = node.minimum_finish(&earliest)? {
                if day >= finish {
                    finish = day;
                    driver.insert(id, predecessor);
                }
            }
            earliest.insert(id, finish);
            end = end.max(Some((finish, id)));
        }
        let mut critical_path = Vec::new();
        let mut cursor = end.map(|(_, id)| id);
        while let Some(id) = cursor {
            critical_path.push(id);
            cursor = driver.get(&id).copied();
        }
        critical_path.reverse();

        let duration_days = end.map_or(0, |(finish, _)| finish);
        let mut latest = BTreeMap::new();
        let mut timings = BTreeMap::new();
        for &id in self.order.iter().rev() {
            let node = self.node(id)?;
            let duration = i64::from(node.task.duration_days);
            let earliest_finish = *earliest.get(&id).ok_or(DagError::UnknownTask(id))?;
            let latest_finish = latest.get(&id).copied().unwrap_or(duration_days);
            for edge in &node.incoming {
                let limit = latest_finish
                    .checked_sub(edge.offset)
                    .ok_or(DagError::Overflow)?;
                let bound = latest.entry(edge.predecessor).or_insert(duration_days);
                *bound = (*bound).min(limit);
            }
            timings.insert(
                id,
                TaskTiming {
                    earliest_start: earliest_finish
                        .checked_sub(duration)
                        .ok_or(DagError::Overflow)?,
                    earliest_finish,
                    latest_start: latest_finish
                        .checked_sub(duration)
                        .ok_or(DagError::Overflow)?,
                    latest_finish,
                    slack_days: latest_finish
                        .checked_sub(earliest_finish)
                        .ok_or(DagError::Overflow)?,
                },
            );
        }
        Ok(Schedule {
            duration_days,
            critical_path,
            timings,
        })
    }

    /// Move one finish by a signed delta. A delay consumes existing gaps before
    /// pushing successors. An advance never pulls successors earlier. Return
    /// only changed tasks in topological order, leaving the snapshot untouched.
    pub fn preview_due_date_shift(
        &self,
        task_id: i64,
        delta_days: i64,
    ) -> Result<Vec<DueDateShift>, DagError> {
        let requested = self
            .node(task_id)?
            .task
            .due_day
            .checked_add(delta_days)
            .ok_or(DagError::Overflow)?;
        if delta_days == 0 {
            return Ok(Vec::new());
        }
        let mut affected = BTreeSet::from([task_id]);
        let mut finishes = BTreeMap::new();
        let mut shifts = Vec::new();
        for &id in &self.order {
            let node = self.node(id)?;
            let old_due_day = node.task.due_day;
            let mut new_due_day = old_due_day;
            if affected.contains(&id) {
                let minimum = node.minimum_finish(&finishes)?.map(|(day, _)| day);
                if id == task_id {
                    if let Some(minimum_day) = minimum.filter(|&day| day > requested) {
                        return Err(DagError::DueBeforeMinimum {
                            task_id,
                            minimum_day,
                        });
                    }
                    new_due_day = requested;
                } else if let Some(day) = minimum {
                    new_due_day = old_due_day.max(day);
                }
            }
            finishes.insert(id, new_due_day);
            if new_due_day != old_due_day {
                shifts.push(DueDateShift {
                    task_id: id,
                    old_due_day,
                    new_due_day,
                });
                if new_due_day > old_due_day {
                    affected.extend(node.successors.iter().copied());
                }
            }
        }
        Ok(shifts)
    }
}

fn kahn_order(nodes: &BTreeMap<i64, Node>) -> Result<Vec<i64>, DagError> {
    let mut remaining = BTreeMap::new();
    let mut ready = BTreeSet::new();
    for (&id, node) in nodes {
        remaining.insert(id, node.incoming.len());
        if node.incoming.is_empty() {
            ready.insert(id);
        }
    }
    let mut order = Vec::with_capacity(nodes.len());
    while let Some(id) = ready.pop_first() {
        order.push(id);
        remaining.remove(&id);
        let node = nodes.get(&id).ok_or(DagError::UnknownTask(id))?;
        for successor in &node.successors {
            let count = remaining
                .get_mut(successor)
                .ok_or(DagError::UnknownTask(*successor))?;
            *count = count.checked_sub(1).ok_or(DagError::Overflow)?;
            if *count == 0 {
                ready.insert(*successor);
            }
        }
    }
    // Some blocked tasks may only be downstream of a cycle. Follow residual
    // predecessors until one repeats, then reverse just that loop.
    if let Some(&first) = remaining.keys().next() {
        let mut id = first;
        let mut seen = BTreeSet::new();
        let mut path = Vec::new();
        while seen.insert(id) {
            path.push(id);
            let node = nodes.get(&id).ok_or(DagError::UnknownTask(id))?;
            id = node
                .incoming
                .iter()
                .map(|edge| edge.predecessor)
                .filter(|p| remaining.contains_key(p))
                .min()
                .ok_or(DagError::UnknownTask(id))?;
        }
        let mut cycle = vec![id];
        cycle.extend(path.into_iter().rev().take_while(|&task| task != id));
        cycle.push(id);
        return Err(DagError::Cycle(cycle));
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::DependencyKind::*;
    use super::*;

    fn task(id: i64, duration_days: u32, due_day: i64) -> Task {
        Task {
            id,
            duration_days,
            due_day,
        }
    }

    fn edge(predecessor: i64, successor: i64, kind: DependencyKind, lag_days: i32) -> Dependency {
        Dependency {
            predecessor,
            successor,
            kind,
            lag_days,
        }
    }

    fn shift(task_id: i64, old_due_day: i64, new_due_day: i64) -> DueDateShift {
        DueDateShift {
            task_id,
            old_due_day,
            new_due_day,
        }
    }

    #[test]
    fn empty_and_invalid_inputs() -> Result<(), DagError> {
        let empty = TaskDependencyDag::new(&[], &[])?;
        assert!(empty.topological_order().is_empty());
        assert_eq!(
            empty.critical_path()?,
            Schedule {
                duration_days: 0,
                critical_path: vec![],
                timings: BTreeMap::new(),
            }
        );
        assert_eq!(
            empty.preview_due_date_shift(1, 0),
            Err(DagError::UnknownTask(1))
        );
        let one = task(1, 0, 0);
        assert_eq!(
            TaskDependencyDag::new(&[task(0, 1, 1)], &[]).err(),
            Some(DagError::InvalidTaskId(0))
        );
        assert_eq!(
            TaskDependencyDag::new(&[one, one], &[]).err(),
            Some(DagError::DuplicateTask(1))
        );
        for link in [edge(1, 2, FinishToStart, 0), edge(2, 1, FinishToStart, 0)] {
            assert_eq!(
                TaskDependencyDag::new(&[one], &[link]).err(),
                Some(DagError::UnknownTask(2))
            );
        }
        Ok(())
    }

    #[test]
    fn cycle_witness_excludes_blocked_tail_and_reports_self_loop() {
        let tasks = [task(1, 0, 0), task(2, 0, 0), task(3, 0, 0), task(4, 0, 0)];
        let edges = [
            edge(2, 1, FinishToStart, 0),
            edge(2, 4, FinishToFinish, 0),
            edge(4, 3, StartToStart, -1),
            edge(3, 2, StartToFinish, 0),
        ];
        assert_eq!(
            TaskDependencyDag::new(&tasks, &edges).err(),
            Some(DagError::Cycle(vec![2, 4, 3, 2]))
        );
        assert_eq!(
            TaskDependencyDag::new(&tasks, &[edge(1, 1, StartToStart, -1)]).err(),
            Some(DagError::Cycle(vec![1, 1]))
        );
    }

    #[test]
    fn all_endpoint_pairs_constrain_both_passes_and_previews() -> Result<(), DagError> {
        for (kind, lag, finish) in [
            (FinishToStart, 2, 9),
            (StartToStart, 6, 8),
            (FinishToFinish, 2, 7),
            (StartToFinish, 6, 6),
            (FinishToStart, -1, 6),
        ] {
            let dag = TaskDependencyDag::new(
                &[task(1, 5, 5), task(2, 2, finish)],
                &[edge(1, 2, kind, lag)],
            )?;
            let schedule = dag.critical_path()?;
            assert_eq!(schedule.duration_days, finish);
            assert_eq!(schedule.critical_path, [1, 2]);
            assert!(schedule.timings.values().all(|t| t.slack_days == 0));
            assert_eq!(
                dag.preview_due_date_shift(1, 3)?,
                [
                    shift(1, 5, 8),
                    shift(2, finish, finish.checked_add(3).ok_or(DagError::Overflow)?)
                ]
            );
        }
        Ok(())
    }

    #[test]
    fn diamond_slack_and_minimal_cascade_are_order_independent() -> Result<(), DagError> {
        let mut tasks = [
            task(4, 2, 10),
            task(3, 5, 7),
            task(1, 2, 2),
            task(2, 1, 5),
            task(5, 0, 20),
        ];
        let mut edges = [
            edge(1, 3, FinishToStart, 0),
            edge(1, 2, FinishToStart, 0),
            edge(2, 4, FinishToStart, 1),
            edge(3, 4, FinishToStart, 0),
        ];
        let dag = TaskDependencyDag::new(&tasks, &edges)?;
        tasks.reverse();
        edges.reverse();
        let reversed = TaskDependencyDag::new(&tasks, &edges)?;
        assert_eq!(dag.topological_order(), [1, 2, 3, 4, 5]);
        assert_eq!(reversed.topological_order(), dag.topological_order());
        let schedule = dag.critical_path()?;
        assert_eq!(reversed.critical_path()?, schedule);
        assert_eq!(schedule.duration_days, 9);
        assert_eq!(schedule.critical_path, [1, 3, 4]);
        assert_eq!(
            schedule.timings.get(&2),
            Some(&TaskTiming {
                earliest_start: 2,
                earliest_finish: 3,
                latest_start: 5,
                latest_finish: 6,
                slack_days: 3,
            })
        );
        assert_eq!(schedule.timings.get(&5).map(|t| t.slack_days), Some(9));
        let changes = [
            shift(1, 2, 6),
            shift(2, 5, 7),
            shift(3, 7, 11),
            shift(4, 10, 13),
        ];
        assert_eq!(dag.preview_due_date_shift(1, 4)?, changes);
        assert_eq!(reversed.preview_due_date_shift(1, 4)?, changes);
        assert_eq!(
            dag.preview_due_date_shift(1, 1)?,
            [shift(1, 2, 3), shift(3, 7, 8)]
        );
        assert_eq!(dag.preview_due_date_shift(4, -1)?, [shift(4, 10, 9)]);
        assert_eq!(dag.preview_due_date_shift(1, -1)?, [shift(1, 2, 1)]);
        assert_eq!(
            dag.preview_due_date_shift(4, -2),
            Err(DagError::DueBeforeMinimum {
                task_id: 4,
                minimum_day: 9
            })
        );
        assert!(dag.preview_due_date_shift(1, 0)?.is_empty());
        Ok(())
    }

    #[test]
    fn tied_paths_preserve_all_zero_slack_tasks() -> Result<(), DagError> {
        let tasks = [task(1, 2, 2), task(2, 2, 2), task(3, 1, 3)];
        let a = edge(1, 3, FinishToStart, 0);
        let b = edge(2, 3, FinishToStart, 0);
        for edges in [[a, b], [b, a]] {
            let dag = TaskDependencyDag::new(&tasks, &edges)?;
            let schedule = dag.critical_path()?;
            assert_eq!(schedule.critical_path, [2, 3]);
            assert!(schedule.timings.values().all(|t| t.slack_days == 0));
        }
        Ok(())
    }

    #[test]
    fn predecessor_can_finish_last_and_successor_can_start_at_zero() -> Result<(), DagError> {
        let dag = TaskDependencyDag::new(
            &[task(1, 10, 10), task(2, 2, 2)],
            &[edge(1, 2, StartToFinish, -3)],
        )?;
        let schedule = dag.critical_path()?;
        assert_eq!(schedule.duration_days, 10);
        assert_eq!(schedule.critical_path, [1]);
        assert_eq!(
            schedule
                .timings
                .get(&2)
                .map(|t| (t.earliest_start, t.slack_days)),
            Some((0, 8))
        );
        Ok(())
    }

    #[test]
    fn extreme_lags_widen_and_date_overflows_fail_atomically() -> Result<(), DagError> {
        let dag = TaskDependencyDag::new(
            &[task(1, 1, 0), task(2, u32::MAX, 0)],
            &[
                edge(1, 2, FinishToStart, i32::MAX),
                edge(1, 2, StartToFinish, i32::MIN),
            ],
        )?;
        assert_eq!(dag.critical_path()?.duration_days, 6_442_450_943);
        assert_eq!(
            dag.preview_due_date_shift(1, i64::MAX),
            Err(DagError::Overflow)
        );
        let extreme = TaskDependencyDag::new(&[task(1, 0, i64::MIN), task(2, 0, i64::MAX)], &[])?;
        assert_eq!(
            extreme.preview_due_date_shift(1, -1),
            Err(DagError::Overflow)
        );
        assert_eq!(
            extreme.preview_due_date_shift(2, 1),
            Err(DagError::Overflow)
        );
        Ok(())
    }

    #[test]
    fn caps_and_deep_traversals() -> Result<(), DagError> {
        let last = i64::try_from(MAX_NODES).map_err(|_| DagError::Overflow)?;
        let mut tasks: Vec<_> = (1..=last).map(|id| task(id, 1, id)).collect();
        let mut edges: Vec<_> = (1..last)
            .zip(2..=last)
            .map(|(a, b)| edge(a, b, FinishToStart, 0))
            .collect();
        let dag = TaskDependencyDag::new(&tasks, &edges)?;
        let schedule = dag.critical_path()?;
        assert_eq!(schedule.duration_days, last);
        assert_eq!(schedule.critical_path.len(), MAX_NODES);
        assert_eq!(dag.preview_due_date_shift(1, 1)?.len(), MAX_NODES);
        edges.push(edge(last, 1, FinishToStart, 0));
        assert!(
            matches!(TaskDependencyDag::new(&tasks, &edges), Err(DagError::Cycle(path))
            if path.len().checked_sub(1) == Some(MAX_NODES))
        );
        tasks.push(task(i64::MAX, 0, 0));
        assert_eq!(
            TaskDependencyDag::new(&tasks, &[]).err(),
            Some(DagError::TooManyNodes)
        );
        let pair = [task(1, 0, 0), task(2, 0, 0)];
        let mut parallel = vec![edge(1, 2, FinishToFinish, 0); MAX_EDGES];
        assert_eq!(
            TaskDependencyDag::new(&pair, &parallel)?.topological_order(),
            [1, 2]
        );
        parallel.push(edge(1, 2, FinishToStart, 0));
        assert_eq!(
            TaskDependencyDag::new(&pair, &parallel).err(),
            Some(DagError::TooManyEdges)
        );
        Ok(())
    }
}
