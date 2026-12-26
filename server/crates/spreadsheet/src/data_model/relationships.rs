use super::*;

#[derive(Debug)]
pub(super) struct Link {
    one: usize,
    // None is an unmatched source row. Never generate a surrogate key.
    parents: Vec<Option<usize>>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Step {
    source: usize,
    link: usize,
}

impl Model<'_> {
    pub(super) fn build_links(&mut self) -> Result<()> {
        let mut indexes = Vec::new();
        for table in &self.definition.tables {
            let mut index = BTreeMap::new();
            if let Some(pk) = &table.primary_key {
                name(pk)?;
                let field = Field::new(&table.name, pk);
                let (_, column, _) = self.field(&field)?;
                for (row, values) in table.rows.iter().enumerate() {
                    let key = &values[column];
                    if key.value().is_empty() {
                        return Err(ModelError::BlankPrimaryKey { field, row });
                    }
                    if index.insert(key, row).is_some() {
                        return Err(ModelError::DuplicatePrimaryKey {
                            field,
                            key: key.clone(),
                        });
                    }
                }
            }
            indexes.push(index);
        }

        let mut entries = 0;
        for (relationship, rel) in self.definition.relationships.iter().enumerate() {
            let (pk, fk) = match rel.cardinality {
                Cardinality::OneToMany => (&rel.from, &rel.to),
                Cardinality::ManyToOne => (&rel.to, &rel.from),
            };
            let (one, _, kind) = self.field(pk)?;
            let (many, column, foreign_kind) = self.field(fk)?;
            if self.definition.tables[one].primary_key.as_ref() != Some(&pk.column) {
                return Err(ModelError::MissingPrimaryKey(pk.clone()));
            }
            if kind != foreign_kind {
                return Err(ModelError::TypeMismatch(fk.clone()));
            }
            let rows = &self.definition.tables[many].rows;
            entries += rows.len();
            bound(entries, MAX_CELLS, "relationship rows")?;
            let mut parents = Vec::with_capacity(rows.len());
            for (row, values) in rows.iter().enumerate() {
                let key = &values[column];
                let parent = indexes[one].get(key).copied();
                if parent.is_none() {
                    self.diagnostics.push(Diagnostic::Unmatched {
                        relationship,
                        row,
                        key: key.clone(),
                    });
                }
                parents.push(parent);
            }
            if parents.iter().all(Option::is_none) {
                self.diagnostics
                    .push(Diagnostic::NoMatches { relationship });
            }
            self.links.push(Link { one, parents });
            if rel.active {
                self.incoming[many].push(Step {
                    source: one,
                    link: relationship,
                });
                if rel.direction == Direction::Both {
                    self.incoming[one].push(Step {
                        source: many,
                        link: relationship,
                    });
                }
            }
        }
        if self.incoming.iter().all(Vec::is_empty) {
            self.diagnostics.push(Diagnostic::NoActiveRelationships);
        }
        self.check_paths()
    }

    // Walk backwards from each destination. The reverse of the same
    // bidirectional edge is not an independent path. Every other repeat is.
    fn check_paths(&self) -> Result<()> {
        let tables = &self.definition.tables;
        let mut ambiguity = None;
        for (target, destination) in tables.iter().enumerate() {
            let mut seen = BTreeSet::new();
            let mut pending = vec![(target, None)];
            while let Some((table, previous)) = pending.pop() {
                if !seen.insert(table) {
                    ambiguity.get_or_insert((table, target));
                    continue;
                }
                for &Step { source, link } in &self.incoming[table] {
                    if Some(link) == previous {
                        continue;
                    }
                    if source == target {
                        return Err(ModelError::RelationshipCycle(destination.name.clone()));
                    }
                    pending.push((source, Some(link)));
                }
            }
        }
        if let Some((from, to)) = ambiguity {
            return Err(ModelError::AmbiguousPath {
                from: tables[from].name.clone(),
                to: tables[to].name.clone(),
            });
        }
        Ok(())
    }

    /// Active relationship indices in lookup order, many to one at each hop.
    pub fn related_path(&self, from: &str, to: &str) -> Result<Vec<usize>> {
        let start = self.table(from)?;
        let target = self.table(to)?;
        let mut pending = vec![(start, Vec::new())];
        while let Some((table, path)) = pending.pop() {
            for &Step { source, link } in &self.incoming[table] {
                if self.links[link].one == source {
                    let mut next = path.clone();
                    next.push(link);
                    if source == target {
                        return Ok(next);
                    }
                    pending.push((source, next));
                }
            }
        }
        Err(ModelError::NoRelatedPath {
            from: from.into(),
            to: to.into(),
        })
    }

    pub(super) fn follow(&self, row: usize, path: &[usize]) -> Option<usize> {
        path.iter()
            .try_fold(row, |i, &link| self.links[link].parents[i])
    }

    /// None indicates a missing foreign key or orphan at some hop.
    pub fn related(&self, from: &str, row: usize, field: &Field) -> Result<Option<&Item>> {
        let (target, column, _) = self.field(field)?;
        let start = self.table(from)?;
        if row >= self.definition.tables[start].rows.len() {
            return Err(ModelError::InvalidRow {
                table: from.into(),
                row,
            });
        }
        let path = self.related_path(from, &field.table)?;
        Ok(self
            .follow(row, &path)
            .map(|i| &self.definition.tables[target].rows[i][column]))
    }

    // None means no restriction. A full mask is still a restriction: an
    // explicit selection of all real keys does not select unmatched keys.
    pub(super) fn mask(
        &self,
        table: usize,
        previous: Option<usize>,
        context: &Context,
        work: &mut Work,
    ) -> Result<Option<Vec<bool>>> {
        let data = &self.definition.tables[table];
        let mut mask: Option<Vec<bool>> = None;
        work.spend(context.len() + 1)?;
        for (field, value) in context {
            if field.table == data.name {
                let (_, column, _) = self.field(field)?;
                work.spend(data.rows.len())?;
                let selected = mask.get_or_insert_with(|| vec![true; data.rows.len()]);
                for (keep, row) in selected.iter_mut().zip(&data.rows) {
                    *keep &= &row[column] == value;
                }
            }
        }
        for &Step { source, link } in &self.incoming[table] {
            if Some(link) == previous {
                continue;
            }
            let Some(upstream) = self.mask(source, Some(link), context, work)? else {
                continue;
            };
            let edge = &self.links[link];
            work.spend(data.rows.len() + edge.parents.len())?;
            let selected = mask.get_or_insert_with(|| vec![true; data.rows.len()]);
            if table == edge.one {
                let mut referenced = vec![false; data.rows.len()];
                for (parent, keep) in edge.parents.iter().zip(upstream) {
                    if let Some(i) = parent {
                        referenced[*i] |= keep;
                    }
                }
                for (keep, found) in selected.iter_mut().zip(referenced) {
                    *keep &= found;
                }
            } else {
                for (keep, parent) in selected.iter_mut().zip(&edge.parents) {
                    *keep &= parent.is_some_and(|i| upstream[i]);
                }
            }
        }
        Ok(mask)
    }
}
