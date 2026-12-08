//! Minimal EDIFACT tokenizer for ISO 8859-1 interchanges with optional UNA.

/// One segment: tag plus data elements, each a list of components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Segment {
    pub tag: String,
    pub elements: Vec<Vec<String>>,
}

impl Segment {
    /// First component of data element `index` (1-based after the tag), empty if absent.
    pub fn get(&self, index: usize) -> &str {
        self.component(index, 0)
    }

    /// Component `comp` of data element `index` (1-based after the tag).
    pub fn component(&self, index: usize, comp: usize) -> &str {
        index
            .checked_sub(1)
            .and_then(|i| self.elements.get(i))
            .and_then(|e| e.get(comp))
            .map_or("", String::as_str)
    }
}

/// Splits an interchange into segments. Line breaks between segments are ignored.
pub(crate) fn segments(data: &[u8]) -> Vec<Segment> {
    let mut component_sep = b':';
    let mut element_sep = b'+';
    let mut release = b'?';
    let mut segment_end = b'\'';
    let mut rest = data;
    if let Some(una) = data.strip_prefix(b"UNA")
        && una.len() >= 6
    {
        component_sep = una[0];
        element_sep = una[1];
        release = una[3];
        segment_end = una[5];
        rest = &una[6..];
    }

    let mut result = Vec::new();
    let mut elements: Vec<Vec<String>> = Vec::new();
    let mut components: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut escaped = false;

    for &byte in rest {
        if escaped {
            current.push(char::from(byte));
            escaped = false;
            continue;
        }
        match byte {
            b'\r' | b'\n' => {}
            b if b == release => escaped = true,
            b if b == component_sep => components.push(std::mem::take(&mut current)),
            b if b == element_sep => {
                components.push(std::mem::take(&mut current));
                elements.push(std::mem::take(&mut components));
            }
            b if b == segment_end => {
                components.push(std::mem::take(&mut current));
                elements.push(std::mem::take(&mut components));
                let mut iter = std::mem::take(&mut elements).into_iter();
                let tag = iter
                    .next()
                    .and_then(|c| c.into_iter().next())
                    .unwrap_or_default();
                let tag = tag.trim().to_owned();
                if !tag.is_empty() {
                    result.push(Segment {
                        tag,
                        elements: iter.collect(),
                    });
                }
            }
            // ISO 8859-1 maps bytes 1:1 to the first 256 Unicode code points.
            b => current.push(char::from(b)),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_with_una_and_release() {
        let data = b"UNA:+,? '\r\nDFU+02+016+++++ftam.example.de?:9000'\r\nUNT+2+1'";
        let segs = segments(data);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].tag, "DFU");
        assert_eq!(segs[0].get(1), "02");
        assert_eq!(segs[0].get(7), "ftam.example.de:9000");
        assert_eq!(segs[0].get(9), "");
    }

    #[test]
    fn decodes_latin1() {
        let segs = segments(b"ANS+1+15890+Eisenh\xfcttenstadt'");
        assert_eq!(segs[0].get(3), "Eisenhüttenstadt");
    }
}
