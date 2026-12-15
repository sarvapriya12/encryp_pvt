package resolve

// Limits bounds the inter-procedural flow and wrapper expansion searches.
// Zero fields fall back to DefaultLimits().
type Limits struct {
	// FlowDepth bounds the recursion depth when tracing variable values.
	FlowDepth int
	// FlowValues caps distinct values collected per flow search before stopping.
	FlowValues int
	// FlowSources caps candidate assignment or call sites followed per step.
	FlowSources int
	// WrapperHops bounds how many wrapper call hops expandWrappers composes.
	WrapperHops int
}

// DefaultLimits returns the default bounds for flow and wrapper resolution.
func DefaultLimits() Limits {
	return Limits{
		FlowDepth:   8,
		FlowValues:  4,
		FlowSources: 32,
		WrapperHops: 8,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.FlowDepth <= 0 {
		l.FlowDepth = d.FlowDepth
	}
	if l.FlowValues <= 0 {
		l.FlowValues = d.FlowValues
	}
	if l.FlowSources <= 0 {
		l.FlowSources = d.FlowSources
	}
	if l.WrapperHops <= 0 {
		l.WrapperHops = d.WrapperHops
	}
	return l
}

// maxWrapperSinks caps the number of composed sink summaries per function definition.
const maxWrapperSinks = 64
