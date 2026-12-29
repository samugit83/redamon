## Example Core plugin

### Example Nodes

**ExampleNote** - A note the example plugin leaves in a project. One per project
- id (string): always "example-note"
- text (string): what the last scan wrote
- updated_at (datetime): when it was written

## Example Core plugin Relationships

- `(n:ExampleNote)-[:DESCRIBES]->(v:Vulnerability)` - the informational finding the note is about
