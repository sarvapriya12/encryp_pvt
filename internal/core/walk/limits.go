package walk

// DefaultWorkerCap caps the default number of parallel workers when
// Options.Workers is 0, bounding memory and file-handle pressure on high-core
// machines.
const DefaultWorkerCap = 8

// maxDepth bounds directory nesting; deeper directories are not entered.
const maxDepth = 200
