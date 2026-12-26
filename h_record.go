package soar

// recordTries is how many queries in a row a path that never answered loses before it asks for the
// other record type.
const recordTries = 3

// tryOtherRecord moves a path that never answered from TXT to AAAA and back, every recordTries
// losses: some networks drop TXT queries without a word, where a REFUSED moves the path at once.
func (p *path) tryOtherRecord() {
	if p.verified || p.txtOK || p.consec%recordTries != recordTries-1 {
		return
	}
	if p.qtype == typeTXT {
		p.qtype = typeAAAA
	} else {
		p.qtype = typeTXT
	}
}
