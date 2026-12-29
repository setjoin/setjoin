use super::image::WP;
use super::*;
use crate::model::{parse_edit_text, push_escaped_attr, push_escaped_text, Run};

fn plain(text: &str) -> Result<String> {
    if text.len() > MAX_TEXT
        || text
            .bytes()
            .filter(|b| matches!(b, b'\r' | b'\n' | b'\t'))
            .count()
            > 65_536
    {
        return Err(Limit("edit text"));
    }
    let items = parse_edit_text(text).map_err(|_| Invalid("invalid XML character"))?;
    Ok(format!(
        "<w:p>{}</w:p>",
        Run::new_unstyled("w", items).render("w")
    ))
}

fn start_of_tag_end(xml: &str, start: usize) -> Result<usize> {
    let len = xml[start..]
        .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        .ok_or(Invalid("start tag"))?;
    Ok(start + len)
}

fn cell_xml(span: usize, continuation: bool, content: &str) -> String {
    let merge = if continuation { "<w:vMerge/>" } else { "" };
    format!(r#"<w:tc><w:tcPr><w:gridSpan w:val="{span}"/>{merge}</w:tcPr>{content}</w:tc>"#)
}

impl FlowDocument {
    fn replace(&mut self, mut patches: Vec<(Range<usize>, String)>) -> Result<()> {
        patches.sort_by_key(|(range, _)| range.start);
        let mut cursor = 0;
        let mut xml = String::with_capacity(self.xml.len());
        for (range, replacement) in patches {
            let original = self
                .xml
                .get(cursor..range.start)
                .ok_or(Invalid("overlapping edits"))?;
            if xml.len() + original.len() + replacement.len() > MAX_XML {
                return Err(Limit("XML bytes"));
            }
            xml.push_str(original);
            xml.push_str(&replacement);
            cursor = range.end;
        }
        if xml.len() + self.xml.len() - cursor > MAX_XML {
            return Err(Limit("XML bytes"));
        }
        xml.push_str(&self.xml[cursor..]);
        self.body = parse::body(&xml, self.package.as_ref())?;
        self.xml = xml;
        self.modified = true;
        Ok(())
    }

    /// Insert before a block, or append before the final section properties.
    pub fn insert_paragraph(&mut self, block: usize, text: &str) -> Result<()> {
        let at = if block == self.blocks().len() {
            self.body.end
        } else {
            self.blocks()
                .get(block)
                .ok_or(Invalid("block index"))?
                .range()
                .start
        };
        self.replace(vec![(at..at, plain(text)?)])
    }

    /// Move pictures first so deleting text can never silently discard them.
    pub fn delete_paragraph(&mut self, block: usize) -> Result<()> {
        let p = self.paragraph(block)?;
        if !p.images.is_empty() {
            return Err(Invalid("paragraph owns drawings"));
        }
        self.replace(vec![(p.range.clone(), String::new())])
    }

    /// Edit one w:t in document order without rewriting its run or moving
    /// neighboring drawings. Use insert_paragraph for additional blocks.
    pub fn set_text(&mut self, block: usize, index: usize, text: &str) -> Result<()> {
        let range = self
            .paragraph(block)?
            .text_nodes
            .get(index)
            .ok_or(Invalid("text index"))?
            .clone();
        if text.len() > MAX_TEXT || text.contains(['\r', '\n', '\t']) {
            return Err(Invalid("expected a single text node"));
        }
        let mut xml = String::from(r#"<w:t xml:space="preserve">"#);
        push_escaped_text(&mut xml, text);
        xml.push_str("</w:t>");
        self.replace(vec![(range, xml)])
    }

    /// Supply one value per grid column. Vertical merges intersecting the
    /// insertion extend through the new row and require empty covered values.
    pub fn insert_row(&mut self, block: usize, index: usize, values: &[&str]) -> Result<()> {
        let table = self.table(block)?;
        if index > table.rows.len() || values.len() != table.grid.len() {
            return Err(Invalid("row index or width"));
        }
        let next = table.rows.get(index);
        let at = match next {
            Some(row) => row.range.start,
            None => table.rows.last().ok_or(Invalid("empty table"))?.range.end,
        };
        let mut row = String::from("<w:tr>");
        let mut col = 0;
        while col < values.len() {
            let through = next.and_then(|r| {
                r.cells
                    .iter()
                    .find(|c| c.column == col && c.merge == Some(VerticalMerge::Continue))
            });
            let span = through.map_or(1, |c| c.span);
            if through.is_some() {
                if values[col..col + span].iter().any(|v| !v.is_empty()) {
                    return Err(Invalid("covered cell value"));
                }
                row.push_str(&cell_xml(span, true, "<w:p/>"));
            } else {
                row.push_str(&cell_xml(span, false, &plain(values[col])?));
            }
            if row.len() > MAX_XML {
                return Err(Limit("row XML"));
            }
            col += span;
        }
        row.push_str("</w:tr>");
        self.replace(vec![(at..at, row)])
    }

    /// Promote any surviving continuation whose restart is being removed.
    pub fn delete_row(&mut self, block: usize, index: usize) -> Result<()> {
        let table = self.table(block)?;
        let row = table.rows.get(index).ok_or(Invalid("row index"))?;
        if table.rows.len() == 1 {
            return Err(Invalid("last row"));
        }
        let mut patches = vec![(row.range.clone(), String::new())];
        if let Some(next) = table.rows.get(index + 1) {
            for c in &next.cells {
                if c.merge != Some(VerticalMerge::Continue) {
                    continue;
                }
                if let Some(source) = row
                    .cells
                    .iter()
                    .find(|r| r.column == c.column && r.merge == Some(VerticalMerge::Restart))
                {
                    if source.scoped || c.scoped {
                        return Err(Invalid("row promotion would change XML scope"));
                    }
                    patches.push((
                        c.merge_tag.clone().ok_or(Invalid("merge tag"))?,
                        r#"<w:vMerge w:val="restart"/>"#.into(),
                    ));
                    let mut content = self.xml[source.contents.clone()].to_owned();
                    // A hidden label is still source content. Only discard
                    // a continuation's mandatory empty paragraph.
                    if !c.placeholder {
                        content.push_str(&self.xml[c.contents.clone()]);
                    }
                    patches.push((c.contents.clone(), content));
                }
            }
        }
        self.replace(patches)
    }

    /// Explicitly replace the cell's paragraphs. Indices count physical cells.
    pub fn set_cell_text(
        &mut self,
        block: usize,
        row: usize,
        cell: usize,
        text: &str,
    ) -> Result<()> {
        let c = self
            .table(block)?
            .rows
            .get(row)
            .and_then(|r| r.cells.get(cell))
            .ok_or(Invalid("cell index"))?;
        if c.merge == Some(VerticalMerge::Continue) {
            return Err(Invalid("covered cell"));
        }
        self.replace(vec![(c.contents.clone(), plain(text)?)])
    }

    /// Join adjacent simple cells, retaining their paragraphs in grid order.
    /// Refuse styled or vertically merged cells to avoid dropping properties.
    pub fn merge_cells(&mut self, block: usize, row: usize, cells: Range<usize>) -> Result<()> {
        let cells = self
            .table(block)?
            .rows
            .get(row)
            .and_then(|r| r.cells.get(cells))
            .ok_or(Invalid("cell range"))?;
        if cells.len() < 2 || cells.iter().any(|c| !c.simple || c.merge.is_some()) {
            return Err(Invalid("unsafe merge"));
        }
        let mut content = String::new();
        for c in cells {
            content.push_str(&self.xml[c.contents.clone()]);
        }
        let range = cells[0].range.start..cells[cells.len() - 1].range.end;
        self.replace(vec![(
            range,
            cell_xml(cells.iter().map(|c| c.span).sum(), false, &content),
        )])
    }

    /// Split a horizontal span. All existing paragraphs stay in its first cell.
    pub fn split_cell(&mut self, block: usize, row: usize, cell: usize) -> Result<()> {
        let c = self
            .table(block)?
            .rows
            .get(row)
            .and_then(|r| r.cells.get(cell))
            .ok_or(Invalid("cell index"))?;
        if !c.simple || c.span == 1 || c.merge.is_some() {
            return Err(Invalid("unsafe split"));
        }
        let mut xml = cell_xml(1, false, &self.xml[c.contents.clone()]);
        xml.push_str(&"<w:tc><w:p/></w:tc>".repeat(c.span - 1));
        self.replace(vec![(c.range.clone(), xml)])
    }

    /// Merge simple cells with identical grid footprints down a range of
    /// rows. Only the restart contains the collected paragraphs.
    pub fn merge_vertical(
        &mut self,
        block: usize,
        rows: Range<usize>,
        column: usize,
    ) -> Result<()> {
        let rows = self
            .table(block)?
            .rows
            .get(rows)
            .ok_or(Invalid("row range"))?;
        if rows.len() < 2 {
            return Err(Invalid("vertical merge needs two rows"));
        }
        let mut patches = Vec::new();
        let mut content = String::new();
        let mut span = None;
        for row in rows {
            let cell = row
                .cells
                .iter()
                .find(|c| c.column == column)
                .ok_or(Invalid("column"))?;
            if !cell.simple
                || cell.scoped
                || cell.merge.is_some()
                || span.is_some_and(|s| s != cell.span)
            {
                return Err(Invalid("unsafe vertical merge"));
            }
            span = Some(cell.span);
            content.push_str(&self.xml[cell.contents.clone()]);
            patches.push((cell.range.clone(), cell_xml(cell.span, true, "<w:p/>")));
        }
        let span = span.ok_or(Invalid("empty merge"))?;
        patches[0].1 = format!(
            r#"<w:tc><w:tcPr><w:gridSpan w:val="{span}"/><w:vMerge w:val="restart"/></w:tcPr>{content}</w:tc>"#
        );
        self.replace(patches)
    }

    /// Unmerge from a restart through its last continuation, keeping cell formatting.
    pub fn split_vertical(&mut self, block: usize, row: usize, column: usize) -> Result<()> {
        let rows = self.table(block)?.rows.get(row..).ok_or(Invalid("row"))?;
        let mut patches = Vec::new();
        for row in rows {
            let expected = if patches.is_empty() {
                VerticalMerge::Restart
            } else {
                VerticalMerge::Continue
            };
            let Some(cell) = row
                .cells
                .iter()
                .find(|c| c.column == column && c.merge == Some(expected))
            else {
                break;
            };
            patches.push((
                cell.merge_tag.clone().ok_or(Invalid("merge tag"))?,
                String::new(),
            ));
        }
        if patches.is_empty() {
            return Err(Invalid("missing restart"));
        }
        self.replace(patches)
    }

    /// Move an existing drawing to the end of another body paragraph.
    pub fn move_image(&mut self, id: u32, block: usize) -> Result<()> {
        let source = self.image(id)?.range.clone();
        let p = self.paragraph(block)?.range.clone();
        {
            let doc =
                package::parse_xml(package::DOCUMENT_PART, &self.xml).map_err(FlowError::Open)?;
            let parent = doc
                .descendants()
                .find(|n| n.is_element() && n.range() == source)
                .and_then(|n| n.parent_element())
                .ok_or(Invalid("drawing run"))?;
            let dest = doc
                .descendants()
                .find(|n| n.is_element() && n.range() == p)
                .ok_or(Invalid("drawing destination"))?;
            if parent
                .namespaces()
                .any(|ns| dest.lookup_namespace_uri(ns.name()) != Some(ns.uri()))
                || parent.default_namespace() != dest.default_namespace()
            {
                return Err(Invalid("drawing move would change XML scope"));
            }
        }
        let run = format!("<w:r>{}</w:r>", &self.xml[source.clone()]);
        let (target, insert) = if let Some(i) = self.xml[p.clone()].rfind("</") {
            let at = p.start + i;
            (at..at, run)
        } else {
            let name_end = start_of_tag_end(&self.xml, p.start)?;
            (
                p.end - 2..p.end,
                format!(">{run}</{}>", &self.xml[p.start + 1..name_end]),
            )
        };
        self.replace(vec![(source, String::new()), (target, insert)])
    }

    pub fn set_anchor_offset(&mut self, id: u32, x_emu: i32, y_emu: i32) -> Result<()> {
        let a = self
            .image(id)?
            .anchor
            .as_ref()
            .ok_or(Invalid("inline image"))?;
        let patches = a
            .offsets
            .iter()
            .cloned()
            .zip([x_emu, y_emu])
            .map(|(range, value)| {
                (
                    range,
                    format!(r#"<wp:posOffset xmlns:wp="{WP}">{value}</wp:posOffset>"#),
                )
            })
            .collect();
        self.replace(patches)
    }

    /// Switching to tight wrap without an outline creates a rectangular outline.
    pub fn set_wrap(&mut self, id: u32, wrap: Wrap, behind_doc: bool) -> Result<()> {
        let a = self
            .image(id)?
            .anchor
            .as_ref()
            .ok_or(Invalid("inline image"))?;
        let mut patches = Vec::new();
        if a.wrap != wrap {
            let tag = match wrap {
                Wrap::None => format!(r#"<wp:wrapNone xmlns:wp="{WP}"/>"#),
                Wrap::TopAndBottom => format!(r#"<wp:wrapTopAndBottom xmlns:wp="{WP}"/>"#),
                Wrap::Square => format!(r#"<wp:wrapSquare xmlns:wp="{WP}" wrapText="bothSides"/>"#),
                Wrap::Tight => format!(
                    r#"<wp:wrapTight xmlns:wp="{WP}" wrapText="bothSides"><wp:wrapPolygon edited="0"><wp:start x="0" y="0"/><wp:lineTo x="21600" y="0"/><wp:lineTo x="21600" y="21600"/><wp:lineTo x="0" y="21600"/><wp:lineTo x="0" y="0"/></wp:wrapPolygon></wp:wrapTight>"#
                ),
            };
            patches.push((a.wrap_tag.clone(), tag));
        }
        let value = u8::from(behind_doc);
        if let Some(attr) = &a.behind_attr {
            patches.push((attr.clone(), value.to_string()));
        } else {
            let at = start_of_tag_end(&self.xml, a.start)?;
            patches.push((at..at, format!(r#" behindDoc="{value}""#)));
        }
        self.replace(patches)
    }

    pub fn set_alt_text(&mut self, id: u32, descr: &str, title: &str) -> Result<()> {
        let i = self.image(id)?;
        let mut patches = Vec::new();
        for (attr, name, text) in [
            (&i.description, "descr", descr),
            (&i.title_attr, "title", title),
        ] {
            if text.len() > 4096 || text.contains(['\r', '\n', '\t']) {
                return Err(Invalid("alt text"));
            }
            let mut escaped = String::new();
            push_escaped_attr(&mut escaped, text);
            if let Some(range) = attr {
                patches.push((range.clone(), escaped));
            } else {
                patches.push((
                    i.attr_start..i.attr_start,
                    format!(r#"{name}="{escaped}" "#),
                ));
            }
        }
        self.replace(patches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::WML_NS;

    #[test]
    fn incomplete_grid_rolls_back_all_patches() -> Result<()> {
        let xml = format!(
            "<w:document xmlns:w='{WML_NS}'><w:body><w:tbl>\
             <w:tblGrid><w:gridCol w:w='600'/><w:gridCol w:w='600'/></w:tblGrid>\
             <w:tr><w:tc><w:p/></w:tc><w:tc><w:p/></w:tc></w:tr>\
             </w:tbl></w:body></w:document>"
        );
        let mut doc = FlowDocument::from_xml(&xml)?;
        // A valid first patch must not leak through when the second leaves a gap.
        let cells = &doc.table(0)?.rows[0].cells;
        let patches = vec![
            (cells[0].contents.clone(), plain("changed")?),
            (cells[1].range.clone(), String::new()),
        ];
        let result = doc.replace(patches);
        assert!(matches!(result, Err(Invalid("incomplete grid"))));
        assert_eq!(doc.xml(), xml);
        assert!(!doc.modified);
        assert_eq!(doc.table(0)?.rows[0].cells.len(), 2);
        doc.insert_row(0, 1, &["A", "B"])?;
        assert_eq!(doc.table(0)?.rows.len(), 2);
        Ok(())
    }
}
