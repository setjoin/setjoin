use super::super::{
    AnimationEffect as Effect, AnimationStartMode as Mode, AnimationStep, AnimationTimeline,
};
use crate::ooxml::{A_NS, PM_NS};

// Reserve four IDs per step so effect IDs retain author order across main
// and interactive sequences without overloading shape IDs or build groups.
pub(super) fn effect_id(index: usize) -> usize {
    5 + 4 * index
}

impl AnimationTimeline {
    /// Emit a standalone PresentationML tree. Use TimingXml::with_timeline
    /// when editing an existing tree so its unowned bytes are preserved.
    pub fn to_xml(&self) -> String {
        let sequences = self.sequences();
        format!(
            r#"<p:timing xmlns:p="{PM_NS}"><p:tnLst><p:par><p:cTn id="1" dur="indefinite" restart="never" nodeType="tmRoot"><p:childTnLst>{sequences}</p:childTnLst></p:cTn></p:par></p:tnLst></p:timing>"#
        )
    }

    pub(super) fn sequences(&self) -> String {
        let mut main = String::new();
        let mut interactive = String::new();
        for (first, group) in self.groups() {
            let mut effects = String::new();
            for (offset, step) in group.iter().enumerate() {
                effects.push_str(&effect(step, first + offset, offset == 0));
            }
            let id = effect_id(first) - 1;
            let delay = if group[0].start == Mode::OnClick {
                "indefinite"
            } else {
                "0"
            };
            let par = format!(
                r#"<p:par><p:cTn id="{id}" fill="hold"><p:stCondLst><p:cond delay="{delay}"/></p:stCondLst><p:childTnLst>{effects}</p:childTnLst></p:cTn></p:par>"#
            );
            if let Mode::OnShapeClick(trigger) = group[0].start {
                let seq = id - 1;
                interactive.push_str(&format!(r#"<p:seq xmlns:p="{PM_NS}" concurrent="1"><p:cTn id="{seq}" restart="never" nodeType="interactiveSeq"><p:stCondLst><p:cond evt="onClick" delay="0"><p:tgtEl><p:spTgt spid="{trigger}"/></p:tgtEl></p:cond></p:stCondLst><p:childTnLst>{par}</p:childTnLst></p:cTn></p:seq>"#));
            } else {
                main.push_str(&par);
            }
        }
        format!(
            r#"<p:seq xmlns:p="{PM_NS}" concurrent="1" nextAc="seek"><p:cTn id="2" dur="indefinite" nodeType="mainSeq"><p:childTnLst>{main}</p:childTnLst></p:cTn><p:prevCondLst><p:cond evt="onPrev" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:prevCondLst><p:nextCondLst><p:cond evt="onNext" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:nextCondLst></p:seq>{interactive}"#
        )
    }
}

fn effect(step: &AnimationStep, index: usize, first: bool) -> String {
    let id = effect_id(index);
    let kind = match step.start {
        Mode::OnClick | Mode::OnShapeClick(_) => "clickEffect",
        Mode::WithPrevious => "withEffect",
        Mode::AfterPrevious => "afterEffect",
    };
    let delay = step.delay_ms;
    let cond = if first {
        format!(r#"<p:cond delay="{delay}"/>"#)
    } else {
        let previous = id - 4;
        let event = if step.start == Mode::WithPrevious {
            "onBegin"
        } else {
            "onEnd"
        };
        format!(r#"<p:cond evt="{event}" delay="{delay}"><p:tn val="{previous}"/></p:cond>"#)
    };
    let (class, preset, behavior) = behavior(step, id + 1);
    // Duration is in milliseconds, repeatCount in thousandths of a cycle.
    let duration = step.duration_ms;
    let repeats = step.repeat_count * 1000;
    format!(
        r#"<p:par><p:cTn id="{id}" presetID="{preset}" presetClass="{class}" fill="hold" nodeType="{kind}" dur="{duration}" repeatCount="{repeats}"><p:stCondLst>{cond}</p:stCondLst><p:childTnLst>{behavior}</p:childTnLst></p:cTn></p:par>"#
    )
}

fn behavior(step: &AnimationStep, id: usize) -> (&'static str, u32, String) {
    let target = step.target;
    let (duration, reverse) = if step.effect == Effect::Pulse {
        (step.duration_ms.div_ceil(2), r#" autoRev="1""#)
    } else {
        (step.duration_ms, "")
    };
    let common = |attr: &str| {
        let names = if attr.is_empty() {
            String::new()
        } else {
            format!("<p:attrNameLst><p:attrName>{attr}</p:attrName></p:attrNameLst>")
        };
        format!(
            r#"<p:cBhvr><p:cTn id="{id}" dur="{duration}"{reverse} fill="hold"/><p:tgtEl><p:spTgt spid="{target}"/></p:tgtEl>{names}</p:cBhvr>"#
        )
    };
    match &step.effect {
        Effect::Appear | Effect::Disappear => {
            let (class, visibility) = if step.effect == Effect::Appear {
                ("entr", "visible")
            } else {
                ("exit", "hidden")
            };
            (
                class,
                1,
                format!(
                    r#"<p:set>{}<p:to><p:strVal val="{visibility}"/></p:to></p:set>"#,
                    common("style.visibility")
                ),
            )
        }
        Effect::Fade | Effect::FadeOut => {
            let (class, transition) = if step.effect == Effect::Fade {
                ("entr", "in")
            } else {
                ("exit", "out")
            };
            (
                class,
                10,
                format!(
                    r#"<p:animEffect transition="{transition}" filter="fade">{}</p:animEffect>"#,
                    common("")
                ),
            )
        }
        Effect::FlyIn | Effect::FlyOut => {
            let (class, from, to) = if step.effect == Effect::FlyIn {
                ("entr", "0-#ppt_w/2", "#ppt_x")
            } else {
                ("exit", "#ppt_x", "1+#ppt_w/2")
            };
            (
                class,
                2,
                format!(
                    r#"<p:anim calcmode="lin" valueType="num" from="{from}" to="{to}">{}</p:anim>"#,
                    common("ppt_x")
                ),
            )
        }
        Effect::Spin => (
            "emph",
            8,
            format!(r#"<p:animRot by="21600000">{}</p:animRot>"#, common("r")),
        ),
        Effect::Zoom | Effect::GrowShrink | Effect::Pulse => {
            let (class, preset, from, to) = match step.effect {
                Effect::Zoom => ("entr", 23, 0, 100000),
                Effect::GrowShrink => ("emph", 6, 100000, 150000),
                _ => ("emph", 26, 100000, 110000),
            };
            (
                class,
                preset,
                format!(
                    r#"<p:animScale>{}<p:from x="{from}" y="{from}"/><p:to x="{to}" y="{to}"/></p:animScale>"#,
                    common("")
                ),
            )
        }
        Effect::ColorChange([r, g, b]) => (
            "emph",
            1,
            format!(
                r#"<p:animClr clrSpc="rgb">{}<p:to><a:srgbClr xmlns:a="{A_NS}" val="{r:02X}{g:02X}{b:02X}"/></p:to></p:animClr>"#,
                common("fillcolor")
            ),
        ),
        Effect::MotionPath(path) => (
            "path",
            0,
            format!(
                r#"<p:animMotion origin="layout" path="{}">{}</p:animMotion>"#,
                path.as_str(),
                common("")
            ),
        ),
    }
}
