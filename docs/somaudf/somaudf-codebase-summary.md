```text
SOMAUDF — COMPLETE, SIMPLE, CODEBASE-BASED EXPLANATION
======================================================

SOURCE RULE
===========

This explanation is based only on the attached repository:

SomaUDF-v1.0.zip

No outside documentation, assumptions, or unrelated Anaveshak material has
been used.

Important repository fact:

Although the ZIP filename says “v1.0,” the actual package files identify the
included code as version:

1.10.2

Relevant files:

- pyproject.toml
- src/frontend/package.json

The explanation below describes what is actually present in this repository.

Where the repository documents a limitation, that limitation is stated clearly.
Where a feature exists only as infrastructure, an API, a component, or an
experimental subsystem, it is not described as something more complete than
the code supports.


======================================================================
1. SOMAUDF IN THE SIMPLEST POSSIBLE TERMS
======================================================================

SomaUDF is a visual system for building AI applications.

Instead of writing the entire application manually, a developer can:

1. Open a visual canvas.
2. Drag components onto the canvas.
3. Configure each component.
4. Connect components together.
5. Test the resulting flow.
6. Save it.
7. Run it through the user interface or API.
8. Expose it as an MCP tool.
9. Embed it in another application.
10. Extend it by writing custom Python components.

A basic flow can look like this:

Chat Input
    ↓
Prompt
    ↓
Language Model
    ↓
Chat Output

A more advanced flow can look like this:

User Question
    ↓
Agent
    ├── Search Tool
    ├── Database Tool
    ├── MCP Tool
    └── Another SomaUDF Flow
    ↓
Memory
    ↓
Response

The repository itself describes SomaUDF as:

- Open source.
- Python based.
- Customizable.
- A visual AI workflow builder.
- A system for building AI applications, agents, and workflows.
- Able to expose workflows through APIs and MCP.
- Not tied to one specific model or vector database.


======================================================================
2. THE THREE MAIN PARTS
======================================================================

SomaUDF consists of three main layers.

----------------------------------------------------------------------
2.1 FRONTEND
----------------------------------------------------------------------

Location:

src/frontend

Technology:

- React 19.
- TypeScript.
- Vite.
- @xyflow/react.
- Zustand.
- TanStack React Query.
- React Router.
- Tailwind CSS.
- Radix UI.
- Framer Motion.
- React Hook Form.
- Zod.
- AG Grid.
- Ace code editor.
- Jest.
- Playwright.
- Storybook.

Purpose:

The frontend gives users:

- The visual flow canvas.
- Nodes and connections.
- Component configuration.
- Flow management.
- Playground testing.
- File management.
- Knowledge-base management.
- Settings.
- API-key management.
- Model-provider configuration.
- MCP-server configuration.
- Memories.
- Traces.
- Logs.
- Voice-mode controls.
- Administrative pages.

----------------------------------------------------------------------
2.2 BACKEND
----------------------------------------------------------------------

Primary locations:

src/backend/base/somaudf
src/backend/somaudf

Technology:

- Python.
- FastAPI-style API routing.
- SQLAlchemy-based persistence infrastructure.
- Alembic database migrations.
- Async job execution.
- Local or Redis-backed job queues.
- Authentication and authorization services.
- File and object-storage services.
- Trace and event services.
- Component-loading and graph-building systems.

Purpose:

The backend:

- Stores flows.
- Loads component definitions.
- Validates components.
- Builds and runs graphs.
- Executes Python component code.
- Manages users and authentication.
- Manages files and variables.
- Manages memories.
- Manages knowledge bases.
- Serves APIs.
- Serves MCP endpoints.
- Streams build events.
- Stores messages.
- Manages background jobs.
- Supports multi-worker execution.
- Records traces and events.

----------------------------------------------------------------------
2.3 COMPONENT FRAMEWORK
----------------------------------------------------------------------

Primary location:

src/lfx/src/lfx

Purpose:

The component framework contains the reusable building blocks that users
place on the canvas.

The attached repository contains more than 500 Python component files across
many component families.

The component library includes categories for:

- Models.
- Agents.
- Tools.
- Inputs and outputs.
- Data processing.
- Logic and flow control.
- Prompts.
- Embeddings.
- Vector databases.
- Memory.
- Knowledge bases.
- File ingestion.
- Search.
- Data stores.
- APIs.
- Document loaders.
- Text splitters.
- Output parsers.
- Third-party integrations.
- Custom components.


======================================================================
3. WHAT XYFLOW DOES INSIDE SOMAUDF
======================================================================

SomaUDF uses:

@xyflow/react

The frontend also still includes the older reactflow package for some legacy
types or compatibility, but the active flow-canvas implementation primarily
imports from @xyflow/react.

Relevant frontend areas include:

- src/frontend/src/pages/FlowPage
- src/frontend/src/CustomNodes
- src/frontend/src/CustomEdges
- src/frontend/src/stores/flowStore.ts
- src/frontend/src/utils/reactflowUtils.ts
- src/frontend/src/components/core/canvasControlsComponent
- src/frontend/src/contexts/index.tsx

XYFlow supplies the low-level canvas behavior.

It gives SomaUDF:

- A zoomable workspace.
- Nodes.
- Edges.
- Input and output handles.
- Node movement.
- Node resizing.
- Selection.
- Connection drawing.
- Viewport control.
- Panels.
- Toolbars.
- Background rendering.
- Canvas state.
- ReactFlowProvider context.

XYFlow does not itself run AI models or execute workflows.

SomaUDF adds all application logic around XYFlow:

- Component definitions.
- Component settings.
- Validation.
- Saving.
- Loading.
- Execution.
- API calls.
- Flow history.
- Logs.
- Playground.
- Authentication.
- Files.
- Knowledge.
- Agents.
- MCP.
- Deployment.


======================================================================
4. WHAT A FLOW IS
======================================================================

A flow is a saved graph representing an application process.

A flow contains:

- Nodes.
- Edges.
- Node positions.
- Node configurations.
- Input and output definitions.
- Metadata.
- Flow name.
- Description.
- Ownership information.
- Saved state.

In simple terms:

A flow is the entire connected diagram.

Example:

File Input
    ↓
Text Splitter
    ↓
Embedding Model
    ↓
Vector Store
    ↓
Retriever
    ↓
Agent
    ↓
Chat Output

The codebase supports:

- Creating flows.
- Reading flows.
- Updating flows.
- Deleting flows.
- Duplicating flows.
- Exporting flows.
- Importing flows.
- Running flows.
- Running a single vertex or node.
- Retrieving public flows.
- Flow events.
- Flow versions.
- Flow validation.
- Flow storage.
- Flow sharing.
- Starter projects.
- Flow deployment mappings.


======================================================================
5. WHAT A COMPONENT IS
======================================================================

A component is one functional building block in a flow.

Each component normally defines:

- A name.
- A display name.
- A description.
- An icon.
- Inputs.
- Outputs.
- Configuration fields.
- Python execution logic.
- Output-building methods.
- Optional tools.
- Optional dynamic settings.

Examples from the repository include components for:

- Chat input.
- Chat output.
- Agents.
- Models.
- Prompts.
- API requests.
- Web search.
- File reading.
- File writing.
- Databases.
- Vector stores.
- Conditional logic.
- Loops.
- Parsing.
- Data conversion.
- Memory.
- MCP clients and servers.
- Flow execution.

A component becomes a visual node when it is rendered on the XYFlow canvas.


======================================================================
6. WHAT A NODE IS
======================================================================

A node is the visual representation of a component.

The main reusable node implementation is located under:

src/frontend/src/CustomNodes/GenericNode

A node can display:

- Component name.
- Component icon.
- Description.
- Inputs.
- Outputs.
- Input values.
- Connection handles.
- Build status.
- Execution time.
- Validation state.
- Errors.
- Output preview.
- Advanced fields.
- Tool-mode fields.
- Replacement-component options.

The repository contains specialized support for:

- Generic component nodes.
- Note nodes.
- Node resizing.
- Node toolbars.
- Node input fields.
- Node output fields.
- Output dialogs.
- Build-status indicators.
- Dynamic input rendering.
- Hidden outputs.
- Advanced parameters.
- List-selection inputs.
- Node descriptions.
- Node updates.
- Node code updates.


======================================================================
7. WHAT A HANDLE IS
======================================================================

A handle is the small connection point on a node.

A node can have:

- Input handles.
- Output handles.

Example:

Prompt node output handle
        ↓
Model node input handle

The codebase calculates and renders handles based on component input and
output definitions.

Handle behavior includes:

- Input-type colors.
- Output-type colors.
- Tooltips.
- Muted states.
- Primary-input identification.
- Minimized-node rendering.
- Hidden-output handling.
- Connection compatibility.
- Dynamic re-rendering when node internals change.

Relevant frontend areas include:

- CustomNodes/GenericNode/components/handleRenderComponent
- CustomNodes/GenericNode/components/RenderInputParameters
- CustomNodes/helpers/count-handles.ts
- CustomNodes/utils/get-handle-id.tsx
- CustomNodes/helpers/get-node-input-colors.ts
- CustomNodes/helpers/get-node-output-colors.ts


======================================================================
8. WHAT AN EDGE IS
======================================================================

An edge is the visual line connecting two nodes.

Relevant implementation:

src/frontend/src/CustomEdges/index.tsx

An edge tells the flow:

“Take the output from this component and send it to that component.”

Edges carry graph relationships such as:

Source node
→ Source output
→ Target input
→ Target node

The frontend supports:

- Connection rendering.
- Animated or styled connections.
- Selected-edge behavior.
- Edge deletion.
- Edge validation.
- Custom connection lines.
- Data-type-aware connections.
- Graph serialization.


======================================================================
9. THE VISUAL WORKSPACE
======================================================================

The visual editor is the central SomaUDF workspace.

Primary frontend area:

src/frontend/src/pages/FlowPage

The workspace supports:

- Dragging nodes.
- Moving nodes.
- Connecting nodes.
- Selecting nodes.
- Multi-selection.
- Zooming.
- Panning.
- Zoom-to-fit.
- Zoom reset.
- Smart guides.
- Canvas controls.
- Notes.
- Keyboard shortcuts.
- Copying.
- Pasting.
- Deleting.
- Saving.
- Auto-saving.
- Leaving-page protection.
- Unsaved-change detection.
- Build cancellation.
- Flow search.
- Sidebars.
- Assistant panel.
- Playground panel.
- Trace panel.
- Memory panel.

The application warns or blocks navigation when:

- A flow has unsaved changes.
- A flow is currently building.

The flow page can stop an active build before leaving.


======================================================================
10. CANVAS CONTROLS
======================================================================

The canvas contains control utilities for:

- Zoom in.
- Zoom out.
- Reset zoom.
- Zoom to 100%.
- Zoom to fit.
- Accessing the current viewport.
- Adjusting display behavior.
- Controlling visual navigation.

Relevant files include:

src/frontend/src/components/core/canvasControlsComponent

The code uses XYFlow APIs such as:

- useReactFlow.
- useStore.
- useStoreApi.
- Panel.
- ControlButton.
- useViewport.


======================================================================
11. SMART GUIDES AND NODE ALIGNMENT
======================================================================

The repository includes helper-line logic for visually aligning nodes.

Relevant files:

- FlowPage/components/PageComponent/helpers/helper-lines.ts
- FlowPage/components/PageComponent/components/helper-lines.tsx

The smart-guide behavior helps users align nodes while dragging them.

This affects appearance and layout only.

It does not change execution order.

Execution order is determined by graph connections, not by where a node appears
on the screen.


======================================================================
12. NOTE NODES
======================================================================

SomaUDF supports note nodes.

Relevant location:

src/frontend/src/CustomNodes/NoteNode

A note node is not an executable AI component.

It is used to:

- Explain part of a flow.
- Label a section.
- Leave instructions.
- Document decisions.
- Group visual ideas.
- Improve readability.

Note-node capabilities in the code include:

- Resizing.
- Shrinking.
- Toolbar controls.
- Color selection.
- Multiple note colors.
- Editable content.

The design file defines note colors including:

- Amber.
- Neutral.
- Rose.
- Blue.
- Lime.


======================================================================
13. NODE CONFIGURATION
======================================================================

Each component exposes configurable fields.

Possible field types include:

- Text.
- Number.
- Boolean.
- Dropdown.
- Multiselect.
- Secret.
- Code.
- File.
- Data.
- Model selection.
- Handle-connected value.
- Advanced setting.
- Hidden setting.

The frontend renders these fields in node controls and dialogs.

The code includes:

- Field sorting.
- Parameter filtering.
- Advanced-field processing.
- Conditional display.
- Hidden parameters.
- Tool-mode ordering.
- Input validation.
- Dynamic input updates.

A parameter can be:

- Set directly.
- Connected from another node.
- Supplied through a global variable.
- Overridden at runtime through tweaks.


======================================================================
14. FIXED VALUES AND CONNECTED VALUES
======================================================================

An input can usually receive a value in two ways.

METHOD 1 — FIXED VALUE
----------------------

The developer types the value directly into the node.

Example:

Temperature = 0.2

METHOD 2 — CONNECTED VALUE
--------------------------

The developer connects another node’s output into the input.

Example:

Prompt Output
    ↓
Model Input

This is an important SomaUDF concept:

A field may be manually configured, or its value may come dynamically from
another component.


======================================================================
15. DATA TYPES
======================================================================

The repository includes a type system for data moving between components.

The visual design defines separate colors for multiple data-type families.

The documentation and component framework support types including concepts
such as:

- Text.
- Message.
- Data.
- DataFrame.
- Documents.
- Models.
- Embeddings.
- Vector stores.
- Retrievers.
- Tools.
- Agents.
- Boolean values.
- Numbers.
- Lists.
- Files.

Type information is used to:

- Define component inputs.
- Define component outputs.
- Render handles.
- Color handles.
- Prevent or identify incompatible connections.
- Convert or transform data through dedicated components.


======================================================================
16. COMPONENT CATEGORIES PRESENT IN THE REPOSITORY
======================================================================

The component framework contains broad families including:

CORE AND LOGIC
--------------

- input_output
- flow_controls
- logic
- processing
- utilities
- helpers
- data
- data_source
- output_parsers
- textsplitters
- documentloaders
- link_extractors

AI AND AGENTS
-------------

- agentics
- models_and_agents
- models
- aiml
- codeagents
- crewai
- cuga
- chains
- llm_operations

MEMORY AND KNOWLEDGE
--------------------

- knowledge_bases
- files_and_knowledge
- files_ingestion
- memory-related base classes and components
- vectorstores
- embeddings

MODEL PROVIDERS AND MODEL SYSTEMS
---------------------------------

- amazon
- anthropic
- azure
- baidu
- cohere
- deepseek
- google
- groq
- huggingface
- litellm
- lmstudio
- maritalk
- mistral
- novita
- nvidia
- ollama
- openai
- openrouter
- perplexity
- sambanova
- vertexai
- vllm
- xai

VECTOR AND DATABASE SYSTEMS
---------------------------

- FAISS
- cassandra
- chroma
- clickhouse
- couchbase
- datastax
- elastic
- milvus
- mongodb
- pgvector
- pinecone
- qdrant
- redis
- supabase
- upstash
- vectara
- weaviate
- zep

SEARCH, WEB, AND RETRIEVAL
--------------------------

- apify
- bing
- cloudflare
- duckduckgo bundle
- exa
- firecrawl
- glean
- scrapegraph
- searchapi
- serpapi
- tavily
- wikipedia
- wolframalpha
- yahoosearch
- youtube

CONTENT AND DOCUMENT SYSTEMS
----------------------------

- docling bundle
- notion
- confluence
- unstructured
- arxiv bundle
- assemblyai
- twelvelabs

APPLICATION AND TOOL INTEGRATIONS
---------------------------------

- composio
- git
- homeassistant
- jigsawstack
- mem0
- needle
- olivya
- agentql
- vlmrun

This list represents component families found in the attached source tree.
It does not mean that every component can run without installing credentials,
dependencies, or external services.


======================================================================
17. CORE GENERAL-PURPOSE COMPONENT FUNCTIONS
======================================================================

The documentation and component files expose general functions including:

- API Request.
- Batch Run.
- Calculator.
- Chat Input.
- Chat Output.
- Current Date.
- Data operations.
- DataFrame operations.
- Dynamic data creation.
- File-system access.
- Guardrails.
- If/Else.
- Knowledge Base.
- LLM selector.
- Loop.
- MCP tools.
- Memory.
- Message history.
- Mock data.
- Notify and Listen.
- Parser.
- Policies.
- Python Interpreter.
- Read File.
- Run Flow.
- Smart Router.
- Smart Transform.
- Split Text.
- SQL Database.
- Structured Output.
- Text Operations.
- Type Convert.
- URL handling.
- Web Search.
- Webhook.
- Write File.

These are the functional building blocks used to compose larger applications.


======================================================================
18. FLOW CONTROL
======================================================================

SomaUDF is not limited to straight-line flows.

The component set includes flow-control concepts such as:

- If/Else.
- Loop.
- Smart Router.
- Batch Run.
- Notify and Listen.
- Run Flow.
- Conditional parameters.
- Tool routing.

These allow a flow to:

- Choose between branches.
- Repeat work.
- Process batches.
- Wait for signals.
- Call another flow.
- Select a route based on data.
- Expose different paths to an agent.


======================================================================
19. RUN FLOW COMPONENT
======================================================================

The Run Flow capability allows one flow to invoke another flow.

In simple terms:

Parent Flow
    ↓
Run Child Flow
    ↓
Use Child Flow Result

This permits:

- Reusable subflows.
- Breaking large systems into smaller flows.
- Sharing common logic.
- Building modular applications.

A developer should avoid creating uncontrolled recursive loops between flows.


======================================================================
20. PLAYGROUND
======================================================================

The Playground is SomaUDF’s testing interface.

Relevant locations:

- src/frontend/src/pages/Playground
- src/frontend/src/components/core/playgroundComponent
- src/frontend/src/stores/playgroundStore.ts
- backend chat and build APIs

The Playground lets a user:

- Run a flow.
- Send chat messages.
- View responses.
- Test a flow without building a separate frontend.
- Observe tool calls.
- Inspect outputs.
- Interact with agents.
- Change memory-related behavior.
- Upload or use files where supported.
- Stop or cancel execution.
- Use a shareable playground where enabled.

When a flow contains an Agent, the Playground can display:

- Tool calls.
- Tool results.
- Agent output.
- Execution information.

The Playground is primarily for testing and interaction.
It is not automatically a production-grade application interface.


======================================================================
21. RUNNING A SINGLE COMPONENT
======================================================================

The API includes support for building a specific vertex.

A vertex is effectively one graph node.

The route structure includes a form equivalent to:

POST /build/{flow_id}/vertices/{vertex_id}

This means developers can test an individual component rather than always
running the entire flow.

This is useful for:

- Debugging.
- Isolating failures.
- Testing dependencies.
- Checking node configuration.
- Inspecting intermediate outputs.


======================================================================
22. FULL FLOW EXECUTION
======================================================================

The API includes flow-build and flow-run routes.

Examples present in the source structure include:

- Build a flow.
- Run a flow by ID or name.
- Run public temporary flows.
- Stream build events.
- Cancel builds.
- Retrieve build information.

The backend graph system determines:

- Which nodes are ready.
- Which nodes depend on others.
- Which values move between nodes.
- How outputs are propagated.
- When a node can execute.
- When the graph completes.


======================================================================
23. BUILD EVENTS AND LIVE FEEDBACK
======================================================================

The codebase includes real-time execution feedback.

Mechanisms include:

- Server-Sent Events for build events.
- Flow event APIs.
- Webhook event updates.
- Frontend build-state tracking.
- Node-level status displays.
- Logs added to the flow pool.

The frontend can show node states such as:

- Waiting.
- Building.
- Built.
- Failed.
- Stopped.
- Inactive.

The exact labels and styling may vary by component and current UI state.


======================================================================
24. FLOW POOL
======================================================================

The frontend flow store includes a flow pool.

The flow pool keeps build results associated with node IDs.

It can contain:

- Results.
- Outputs.
- Logs.
- Messages.
- Artifacts.
- Timestamps.
- Parameters.
- Next vertex IDs.
- Inactivated vertices.
- Validity information.

In simple language:

The flow pool is the frontend’s working collection of results produced while
nodes are being built or run.


======================================================================
25. BUILD CANCELLATION
======================================================================

The repository supports cancelling builds.

This exists at:

- UI level.
- API level.
- Background-job level.
- Multi-worker Redis queue level.

A running build can return a job ID.

The job ID can then be used to request cancellation.

The codebase includes:

- Cancellation endpoints.
- Cancel dispatchers.
- Cross-worker cancellation.
- Queue cancellation statistics.
- Watchdog behavior.
- Build-stop handling in the frontend.

This is particularly important for:

- Long-running agents.
- Slow model calls.
- Large ingestion tasks.
- Loops.
- Stuck integrations.


======================================================================
26. FLOW SAVING
======================================================================

The frontend tracks:

- The flow currently shown on the canvas.
- The last saved flow.
- Whether changes are unsaved.
- Whether auto-save is active.
- Whether a build is active.

It compares serialized flow state to detect unsaved changes.

The application can:

- Save a flow.
- Auto-save a flow.
- Warn before leaving.
- Block navigation while building.
- Load an existing flow back onto the canvas.


======================================================================
27. FLOW LOCKING
======================================================================

The documented flow editor includes locking support.

A locked flow is intended to prevent accidental editing.

Locking affects editing behavior in the visual workspace.

It should not be treated as a strong security boundary unless separately
enforced through authorization and infrastructure controls.


======================================================================
28. FLOW IMPORT AND EXPORT
======================================================================

SomaUDF supports exporting and importing flows.

Typical format:

JSON

Export allows the user to:

- Save a flow locally.
- Share a flow definition.
- Move a flow between environments.
- Inspect its serialized structure.
- Use the flow with development tools.

Import allows the user to:

- Load a previously exported flow.
- Add templates.
- Move workflows between installations.
- Reconstruct a flow on the canvas.

Imported flows may still require:

- Credentials.
- Global variables.
- Provider configuration.
- External dependencies.
- Custom components.
- Compatible component versions.


======================================================================
29. STARTER PROJECTS AND TEMPLATES
======================================================================

The repository includes starter-project infrastructure and template support.

Relevant backend areas include:

- initial_setup/starter_projects
- api/v1/starter_projects.py
- template
- template/field
- template tests
- project APIs

Templates help users begin with pre-built application structures.

The repository documentation refers to examples such as:

- Simple Agent.
- Basic prompting.
- Chat with files.
- RAG.
- MCP-based applications.

Templates can be:

- Loaded.
- Customized.
- Saved as new flows.
- Used as teaching examples.
- Distributed through starter projects or packages.


======================================================================
30. PROJECTS
======================================================================

The backend contains project APIs.

Project-related capabilities include:

- Creating projects.
- Reading projects.
- Updating projects.
- Deleting projects.
- Managing project files.
- Installing project dependencies or packages.
- Retrieving project-related URLs.
- Checking installed state.
- Working with MCP-related project helpers.

A project is a higher-level container around application resources.

Depending on configuration, it can group:

- Flows.
- Files.
- Dependencies.
- MCP information.
- Deployment-related resources.


======================================================================
31. FOLDERS
======================================================================

The repository contains folder APIs and frontend flow-management support.

Folders can be used to organize items such as:

- Flows.
- Projects.
- Files.

Folder functions include:

- Create.
- Read.
- Update.
- Delete.
- Download.

Their exact availability in the UI may depend on enabled feature flags.


======================================================================
32. FILE MANAGEMENT
======================================================================

The repository includes file APIs and a frontend Files page.

Relevant areas:

- api/v1/files.py
- api/v2/files.py
- pages/MainPage/pages/filesPage
- services/storage
- projects_files.py

File capabilities include:

- Upload.
- Download.
- Retrieve.
- Update.
- Delete.
- List files associated with flows.
- Store images.
- Work with project files.
- Use uploaded files as component inputs.
- Feed files into knowledge or ingestion workflows.

The exact storage backend can vary by configuration.


======================================================================
33. KNOWLEDGE BASES
======================================================================

The repository includes a full knowledge-base subsystem.

Relevant areas:

- api/v1/knowledge_bases.py
- api/utils/knowledge_base_service.py
- api/utils/kb_helpers.py
- api/utils/kb_metadata.py
- pages/MainPage/pages/knowledgePage
- Components/knowledge-base documentation
- knowledge_bases component package

Capabilities include:

- Creating or referring to knowledge bases.
- Ingesting content.
- Previewing chunks.
- Listing chunks.
- Tracking ingestion runs.
- Cancelling ingestion.
- Retrieving ingestion-run status.
- Embedding content.
- Storing searchable representations.
- Retrieving relevant content in flows.

A simple knowledge flow is:

File
    ↓
Parse
    ↓
Split into chunks
    ↓
Create embeddings
    ↓
Store in knowledge base
    ↓
Search from an agent or flow


======================================================================
34. CHUNKING AND INGESTION
======================================================================

The repository includes:

- Text splitters.
- File ingestion.
- Docling integration.
- Chunk preview.
- Ingestion-run services.
- Knowledge-base ingestion.
- Document parsing.
- Embedding generation.

The flow can break large documents into smaller units called chunks.

Chunks can then be:

- Embedded.
- Stored.
- Searched.
- Returned as context to a model.

Different splitters and ingestion components may apply different logic.


======================================================================
35. RAG
======================================================================

RAG means Retrieval-Augmented Generation.

The repository supports the parts needed for RAG:

- Files.
- Loaders.
- Parsers.
- Text splitting.
- Embedding models.
- Vector stores.
- Retrievers.
- Prompts.
- Language models.
- Chat output.
- Knowledge bases.

Basic RAG flow:

Question
    ↓
Search relevant stored chunks
    ↓
Send chunks plus question to model
    ↓
Generate response

SomaUDF provides visual components to connect these steps.


======================================================================
36. VECTOR STORES
======================================================================

The component tree includes integrations for multiple vector-storage systems,
including component families such as:

- Chroma.
- FAISS.
- Milvus.
- MongoDB-related vector options.
- PGVector.
- Pinecone.
- Qdrant.
- Redis.
- Supabase.
- Upstash.
- Vectara.
- Weaviate.
- Elasticsearch or OpenSearch-related systems.
- DataStax/Cassandra-related systems.
- Couchbase.

A vector store normally holds embeddings so that similar content can be found.

Configuration and availability depend on:

- Installed extras.
- Credentials.
- Running database services.
- Provider-specific settings.


======================================================================
37. EMBEDDINGS
======================================================================

Embedding components convert content into numerical representations.

These are used for:

- Similarity search.
- RAG.
- Knowledge bases.
- Document retrieval.
- Memory retrieval.

The repository includes:

- Base embedding abstractions.
- Provider-specific embedding components.
- Local-model options.
- External-model options.

An embedding is not a human-readable answer.
It is a numerical representation used for matching and retrieval.


======================================================================
38. MODELS
======================================================================

SomaUDF supports model-provider components and provider configuration.

The repository contains component families for providers including:

- Mistral.
- OpenAI.
- Anthropic.
- Google.
- Amazon.
- Azure.
- Ollama.
- LM Studio.
- OpenRouter.
- LiteLLM.
- Groq.
- Hugging Face.
- NVIDIA.
- DeepSeek.
- Cohere.
- Perplexity.
- Vertex AI.
- vLLM.
- xAI.
- Others present in the component tree.

The presence of a provider component means SomaUDF can be configured to call
that provider.

It does not mean:

- Credentials are included.
- Models are included.
- Every provider works offline.
- Every provider exposes identical features.


======================================================================
39. MODEL PROVIDER SETTINGS
======================================================================

The frontend includes a Model Providers settings page.

Relevant location:

src/frontend/src/pages/SettingsPage/pages/ModelProvidersPage

The backend exposes model-option and provider-related APIs, including concepts
such as:

- Available providers.
- Enabled providers.
- Enabled models.
- Default model.
- Provider-variable mappings.
- Provider validation.
- Connection testing.
- Model options.

This centralizes model-provider configuration instead of requiring every node
to repeat all settings.


======================================================================
40. LLM SELECTOR
======================================================================

The repository includes an LLM Selector component.

Its purpose is to let a flow select or configure a language model.

This can simplify flows where:

- A model should be chosen dynamically.
- Provider settings are centralized.
- Different models are used for different tasks.
- A global provider configuration is reused.


======================================================================
41. AGENTS
======================================================================

SomaUDF contains agent support.

An agent is a model-driven component that can decide which tool to use.

Basic agent flow:

User Request
    ↓
Agent
    ├── Tool A
    ├── Tool B
    ├── Tool C
    └── Memory
    ↓
Response

Agent-related code and documentation exist under:

- docs/docs/Agents
- docs/agents
- src/backend/base/somaudf/agentic
- component families such as agentics and models_and_agents
- frontend assistant and playground systems

An agent can:

- Receive instructions.
- Use a configured model.
- Select tools.
- Call tools.
- Read tool results.
- Continue reasoning.
- Return a response.
- Use memory where configured.


======================================================================
42. AGENT TOOLS
======================================================================

A tool is a callable ability available to an agent.

Examples can include:

- Search.
- Calculator.
- API request.
- Database query.
- File lookup.
- MCP tool.
- Another flow.
- Custom Python component.

The repository supports using:

- Components as tools.
- Flows as tools.
- MCP tools.
- Toolkits.
- Provider-specific tools.

An agent should only have the tools deliberately connected or configured for it.


======================================================================
43. TOOL MODE
======================================================================

The frontend contains logic for tool-mode fields.

Tool mode allows a component to be represented or supplied as a tool rather
than only as a normal processing node.

The node UI includes:

- Tool-mode field sorting.
- Tool-related input behavior.
- Dynamic tool configuration.
- Tool handle rendering.

This is used when components are connected to agent tool inputs.


======================================================================
44. MULTI-AGENT SUPPORT
======================================================================

The repository states support for multi-agent orchestration.

The available architecture allows developers to compose multiple agents by:

- Connecting agents in one graph.
- Giving agents different tools.
- Running one flow from another.
- Using message history.
- Using memory.
- Using agentic services.
- Passing outputs between agent nodes.

The repository does not imply that every multi-agent pattern is automatically
safe, correct, or self-managing.

The developer still defines the graph and capabilities.


======================================================================
45. AGENTIC BACKEND
======================================================================

The backend includes a dedicated agentic subsystem:

src/backend/base/somaudf/agentic

It contains areas for:

- API routes.
- Flows.
- Helpers.
- MCP.
- Schemas.
- Services.
- Utilities.
- Agent sessions.
- Agent files.

This indicates that agentic interactions are not handled only as ordinary
frontend nodes; there is dedicated backend support for sessions, files, and
agentic execution.


======================================================================
46. SOMAUDF ASSISTANT
======================================================================

The frontend includes an Assistant Panel.

Relevant areas:

- components/core/assistantPanel
- assistantManagerStore.ts
- docs/features/somaudf-assistant.md
- docs/docs/Flows/somaudf-assistant.mdx

The assistant is designed to help work with flows.

The code includes support for:

- Assistant chat.
- Flow previews.
- Applying flow updates.
- Updating node internals.
- Assistant sidebar state.
- Keyboard shortcuts.
- MCP-related assistant functionality.

The assistant can propose or apply modifications through the supported flow
update mechanisms.

Its exact behavior depends on configured models, services, and feature flags.


======================================================================
47. MCP
======================================================================

MCP means Model Context Protocol.

SomaUDF supports both sides:

1. MCP SERVER.
2. MCP CLIENT.

----------------------------------------------------------------------
47.1 SOMAUDF AS AN MCP SERVER
----------------------------------------------------------------------

A flow can be exposed as a tool that an MCP-compatible client can call.

In simple terms:

SomaUDF Flow
    ↓
Published as MCP Tool
    ↓
External MCP Client Calls It

Backend areas include:

- api/v1/mcp.py
- api/v2/mcp.py
- api/v1/mcp_projects.py
- agentic/mcp
- api/utils/mcp
- project MCP helpers

----------------------------------------------------------------------
47.2 SOMAUDF AS AN MCP CLIENT
----------------------------------------------------------------------

SomaUDF can connect to external MCP servers and use their tools.

Frontend settings include:

- MCP Servers page.
- MCP Client page.

Backend routes include server-management operations such as:

- List servers.
- Add server.
- Update server.
- Delete server.
- Retrieve server configuration.
- Retrieve tools or server information.

----------------------------------------------------------------------
47.3 MCP TOOLS IN FLOWS
----------------------------------------------------------------------

MCP tools can be connected into flows and agents.

This permits an agent to use tools exposed by an external MCP server.


======================================================================
48. API DEPLOYMENT
======================================================================

A saved flow can be run through an API.

The repository provides APIs for:

- Running flows.
- Building flows.
- Providing inputs.
- Returning outputs.
- Streaming events.
- Uploading files.
- Retrieving logs.
- Cancelling jobs.
- Working with public flows.
- Webhook-triggered execution.

The Share interface can generate example client code in forms such as:

- Python.
- JavaScript.
- curl.

This makes a visual flow callable from a normal software application.


======================================================================
49. OPENAI-COMPATIBLE RESPONSE API
======================================================================

The backend includes:

api/v1/openai_responses.py

This exposes an OpenAI Responses-style integration surface.

The endpoint accepts response-oriented requests and maps them into SomaUDF
execution.

The precise compatibility behavior is defined by that route and its schemas.
It should not be assumed to duplicate every OpenAI platform feature.


======================================================================
50. WORKFLOWS API V2
======================================================================

The backend contains a v2 workflow API:

- api/v2/workflow.py
- api/v2/workflow_reconstruction.py
- api/v2/converters.py
- api/v2/schemas.py
- docs/openapi/somaudf-workflows-openapi.json

This subsystem includes:

- Workflow execution interfaces.
- Workflow request and response schemas.
- Conversion logic.
- Workflow reconstruction.
- MCP-related v2 support.
- File-related v2 support.

This exists alongside the older v1 API.


======================================================================
51. WEBHOOKS
======================================================================

The repository contains webhook support.

Functions include:

- Triggering a flow using a webhook.
- Receiving webhook events.
- Retrieving webhook events.
- Frontend real-time feedback through webhook-event handling.
- Webhook component support.

A flow can therefore be activated by an external event.

Example:

External system
    ↓
Webhook
    ↓
SomaUDF Flow
    ↓
Process event
    ↓
Return or send result


======================================================================
52. EMBEDDING FLOWS INTO WEBSITES
======================================================================

The Share functionality includes embedded-chat options.

The repository documentation refers to embedding into:

- HTML.
- React.
- Angular.

This allows an application to display a chat interface backed by a SomaUDF flow.

Embedding does not remove the need for:

- Authentication.
- API security.
- Rate limits.
- Input validation.
- Secure transport.
- Backend protection.


======================================================================
53. SHAREABLE PLAYGROUND
======================================================================

A Playground session can be shared where the feature is available.

This gives another user access to the Playground experience.

It is intended for:

- Demonstration.
- Testing.
- Collaboration.

The repository documentation explicitly distinguishes this from running a
production application.

The Shareable Playground is documented as unavailable in SomaUDF Desktop.


======================================================================
54. MESSAGES
======================================================================

The backend contains message APIs for:

- Listing messages.
- Updating messages.
- Deleting messages.
- Working with message sessions.
- Shared messages.
- Shared sessions.
- Session renaming.
- Message history.

The frontend includes:

- messagesStore.ts
- Messages settings page
- Playground message handling

Messages support chat-based flow interaction and historical sessions.


======================================================================
55. SESSION IDS
======================================================================

Sessions are used to separate conversations or execution contexts.

A session ID can identify:

- A chat conversation.
- Message history.
- Agent state.
- Memory context.
- Shared sessions.

Using different session IDs helps prevent unrelated conversations from being
mixed together.


======================================================================
56. MEMORIES
======================================================================

SomaUDF includes a memory subsystem.

Relevant areas:

- api/v1/memories.py
- services/memory_base
- base/memory
- frontend MemoriesMainContent
- memory documentation
- memory components

Capabilities include:

- Creating memory bases.
- Reading memory bases.
- Updating memory bases.
- Deleting memory bases.
- Listing memory messages.
- Listing memory sessions.
- Flushing memory.
- Regenerating memory.
- Checking memory mismatches.
- Using message history.

Memory allows a flow or agent to retain information across interactions.

Memory is not the same as a vector knowledge base.

Memory generally concerns conversation or agent state.
Knowledge bases generally concern searchable external content.


======================================================================
57. GLOBAL VARIABLES
======================================================================

The frontend includes a Global Variables settings page.

Relevant locations:

- stores/globalVariablesStore
- SettingsPage/pages/GlobalVariablesPage
- backend variable APIs
- services/variable
- global-variable-default APIs

Global variables allow values to be reused across flows or components.

Examples:

- API keys.
- Model names.
- Service URLs.
- Database connection settings.
- Common parameters.

A variable can be:

- Created.
- Read.
- Updated.
- Deleted.
- Referenced by components.
- Associated with defaults.

Sensitive variables must be handled carefully because components can execute
code with backend access.


======================================================================
58. API KEYS
======================================================================

The repository supports API-key management.

Relevant areas:

- api/v1/api_key.py
- SettingsPage/pages/ApiKeysPage
- authentication documentation

Capabilities include:

- Creating API keys.
- Listing keys.
- Deleting keys.
- Checking API-key configuration.
- Authenticating API calls where configured.

API keys protect access to flow APIs only when correctly configured and
enforced.


======================================================================
59. LOGIN AND USER AUTHENTICATION
======================================================================

The backend includes:

- Login.
- Logout.
- Refresh.
- Session lookup.
- Auto-login configuration.
- User management.
- Password reset.
- User identity lookup.

Frontend pages include:

- Login.
- Sign-up.
- Delete account.
- Admin login.
- Protected routes.
- Authentication guards.

The application supports bearer-token-style login flows and user sessions.


======================================================================
60. AUTHORIZATION
======================================================================

The backend contains authorization services and APIs for:

- Roles.
- Role assignments.
- Teams.
- Shares.
- Permissions.
- Authorization audit.
- Current-user authorization information.
- Route dependencies.

Relevant locations include:

- services/authorization
- authz_roles.py
- authz_role_assignments.py
- authz_teams.py
- authz_shares.py
- authz_audit.py
- authz_me.py

This provides application-level management of who can access or manage
resources.

However, the repository’s own security documentation states that this does
not provide strong execution isolation between users.


======================================================================
61. TEAMS AND SHARING
======================================================================

The backend contains team APIs for:

- Creating teams.
- Reading teams.
- Updating teams.
- Deleting teams.
- Adding members.
- Removing members.
- Listing members.

Share APIs support:

- Sharing resources.
- Updating shares.
- Deleting shares.
- Inspecting share information.

These features support collaboration and controlled visibility.


======================================================================
62. ADMINISTRATION
======================================================================

The frontend includes an Admin page and Admin login page.

The backend supports:

- User listing.
- User creation.
- User updates.
- User deletion.
- Role management.
- Team management.
- Sharing management.
- Authorization audits.

Administration behavior depends on authentication and authorization settings.


======================================================================
63. CUSTOM COMPONENTS
======================================================================

SomaUDF supports writing custom Python components.

Relevant areas:

- custom/custom_component
- lfx/components/custom_component
- custom component APIs
- custom component documentation
- component contribution documentation

A custom component can define:

- Inputs.
- Outputs.
- Display information.
- Python logic.
- Dependencies.
- Dynamic fields.
- Tool behavior.

Custom-component APIs include concepts such as:

- Creating a custom component.
- Updating a custom component.
- Validating code.
- Expanding component definitions.
- Retrieving component information.

This is one of SomaUDF’s most powerful capabilities because developers can add
new functionality not included in the built-in component library.


======================================================================
64. PYTHON CODE EXECUTION
======================================================================

The repository includes a Python Interpreter component and custom Python
components.

This means SomaUDF can execute developer-provided Python code.

The repository’s security documentation is explicit:

- SomaUDF is an IDE and code-execution platform.
- Custom Python can access the backend process.
- Code can access the filesystem.
- Code can access the network.
- Code can access system resources available to the SomaUDF process.
- Some model-driven components may generate code that is then executed.

Therefore:

Do not treat a SomaUDF flow as a harmless diagram.

A flow can contain real executable code.


======================================================================
65. COMPONENT CODE EDITOR
======================================================================

The frontend includes Ace-based code-editing support and custom-component
editing behavior.

It includes functionality for:

- Editing component code.
- Checking code validity.
- Updating node code.
- Updating components.
- Rebuilding node definitions.
- Displaying code-related errors.

Changing component code can change:

- Inputs.
- Outputs.
- Runtime behavior.
- Network access.
- File access.
- Tool behavior.


======================================================================
66. EXTENSIONS
======================================================================

The backend contains an extensions API.

The repository includes documentation for:

- Extension overview.
- Extension quickstart.
- Extension manifests.
- Custom dependencies.

Extensions provide a packaging mechanism for adding component bundles or
capabilities.

The workspace configuration contains extension bundles such as:

- DuckDuckGo.
- Arxiv.
- IBM.
- Docling.

Extension lifecycle support includes:

- Discovery.
- Registration.
- Installation-related metadata.
- Compatibility handling.
- Bundled dependencies.


======================================================================
67. BUNDLES
======================================================================

The attached repository contains bundle packages under:

src/bundles

Included bundles are:

- arxiv
- docling
- duckduckgo
- ibm

Bundles package related components and dependencies separately from the core.

The root pyproject file declares these as workspace dependencies and members.

Bundles make it possible to:

- Add integrations modularly.
- Keep optional dependencies separated.
- Ship groups of components.
- Test integrations independently.
- Version package groups.


======================================================================
68. LFX
======================================================================

The component framework is packaged as:

lfx

Location:

src/lfx

LFX contains:

- Component definitions.
- Base classes.
- Schemas.
- Integration components.
- Tools.
- Loaders.
- Models.
- Vector stores.
- Tests.
- Utility functions.

SomaUDF depends on this component framework to populate and execute many
visual nodes.


======================================================================
69. SOMAUDF BASE PACKAGE
======================================================================

The root package depends on:

somaudf-base[complete]

The workspace source is located under:

src/backend/base

This package contains most of the backend platform functionality:

- API.
- Graph execution.
- Authentication.
- Storage.
- Flows.
- Jobs.
- Events.
- Memory.
- Variables.
- Tracing.
- Component loading.
- Serialization.
- Services.
- Database models.
- Migrations.


======================================================================
70. SOMAUDF SDK
======================================================================

The repository contains:

src/sdk

This is packaged as a separate SomaUDF SDK.

Its purpose is to support programmatic interaction with SomaUDF.

The SDK contains:

- Source package.
- README.
- Project configuration.
- Tests.
- Environment configuration example.

Developers can use the SDK instead of manually calling every REST endpoint.


======================================================================
71. SOMAUDF STEPFLOW
======================================================================

The repository contains:

src/somaudf-stepflow

This is a separate package related to executing or translating workflows in a
step-oriented runtime.

It contains:

- Its own Python package.
- README.
- Tests.
- Integration tests.
- Unit tests.

It is a distinct subsystem from the XYFlow frontend canvas.

It should not be assumed that every normal SomaUDF flow automatically uses
Stepflow unless explicitly configured through the package’s supported path.


======================================================================
72. COMPONENT STORE
======================================================================

The frontend includes a Store page and store state.

Relevant locations:

- pages/StorePage
- storeStore.ts
- backend store API
- user likes APIs

The store infrastructure supports:

- Retrieving components or templates.
- Storing shared items.
- User likes.
- Component browsing.
- Adding reusable functionality.

Availability can depend on server configuration and connected services.


======================================================================
73. SEARCHING COMPONENTS
======================================================================

The UI contains:

- Flow sidebar.
- Flow search provider.
- Type store.
- Component lists.
- Fuse.js dependency for search.
- Category structures.
- Store search.

This lets users find a component rather than manually browsing hundreds of
available nodes.


======================================================================
74. COMPONENT REPLACEMENT
======================================================================

The Generic Node code contains replacement-component behavior.

This can help when:

- A component has been deprecated.
- A component is missing.
- A compatible alternative exists.
- A flow is imported from another version.
- A node requires migration.

The node UI can retrieve and present replacement components.


======================================================================
75. LEGACY COMPONENT SUPPORT
======================================================================

The frontend contains a NodeLegacyComponent.

The documentation also includes legacy-component material.

This indicates support for:

- Loading older component definitions.
- Displaying legacy nodes.
- Migrating or replacing old components.
- Maintaining compatibility across versions.

Legacy support does not guarantee that every old component behaves identically
forever.


======================================================================
76. COMPONENT VERSIONING AND MIGRATIONS
======================================================================

The repository contains extensive migration infrastructure.

Relevant areas:

- backend Alembic migrations.
- flow-version APIs.
- extension migration checks.
- bundle porting scripts.
- migration-validation workflows.
- component-index version scripts.
- regression YAML files.
- migration tests.

This handles evolution of:

- Database schema.
- Components.
- Bundles.
- Flow formats.
- Extension packages.
- Starter projects.


======================================================================
77. FLOW VERSIONING
======================================================================

The backend includes flow-version APIs.

Supported concepts include:

- Listing versions.
- Retrieving a version.
- Activating a version.
- Version snapshots.
- Version preview state in the frontend.

This allows users or systems to retain multiple versions of a flow.

Exact version-history behavior depends on the configured persistence layer and
API use.


======================================================================
78. DEPLOYMENTS
======================================================================

The backend includes deployment APIs and deployment mapping infrastructure.

Relevant areas:

- api/v1/deployments.py
- api/v1/mappers/deployments
- deployment contracts
- deployment registry
- Watsonx Orchestrate mapper
- deployment run retrieval

This subsystem can translate or deploy SomaUDF resources into supported
deployment targets.

The included mapper structure specifically shows support for:

- A general deployment-mapper registry.
- Watsonx Orchestrate mapping.

It should not be assumed that every external platform has a mapper.


======================================================================
79. DESKTOP
======================================================================

The README refers to SomaUDF Desktop for:

- Windows.
- macOS.

The repository does not contain the complete desktop-product source in the
same obvious form as the main web application.

The README presents Desktop as a packaged way to run SomaUDF without manually
managing Python dependencies.


======================================================================
80. LOCAL INSTALLATION
======================================================================

The root package defines a command:

somaudf

Entry point:

somaudf.somaudf_launcher:main

The documented local process is:

1. Install the package.
2. Run the SomaUDF command.
3. Open the local browser interface.

The default documented server address is:

127.0.0.1:7860


======================================================================
81. RUNNING FROM SOURCE
======================================================================

The repository contains:

- Makefile.
- Makefile.frontend.
- DEVELOPMENT.md.
- Environment setup scripts.
- Frontend package configuration.
- Python workspace configuration.

The README indicates that source development can be started using the provided
Makefile target.

The development setup supports separate frontend and backend work.


======================================================================
82. DOCKER
======================================================================

The repository includes extensive Docker support.

Locations include:

- docker
- docker/frontend
- docker_example
- deploy
- devcontainer files

Docker configurations cover:

- Development containers.
- Frontend builds.
- Backend builds.
- Combined builds.
- Pre-release images.
- Render deployment.
- CDK-related builds.
- Docker Compose.
- Nginx frontend serving.
- Multi-service deployment examples.


======================================================================
83. DOCKER COMPOSE
======================================================================

The repository includes Compose configurations for combinations of:

- SomaUDF application.
- PostgreSQL.
- Redis.
- Prometheus.
- Frontend and backend services.
- Development environments.

Compose can be used to start a repeatable local or server deployment.


======================================================================
84. DATABASE SUPPORT
======================================================================

The backend uses a service-based database layer with SQLAlchemy-style models
and Alembic migrations.

The repository documents and configures:

- Default local database behavior.
- PostgreSQL.
- Custom databases.
- Enterprise database guidance.

PostgreSQL is used in the multi-worker deployment example.

Optional package dependencies also include PostgreSQL drivers.


======================================================================
85. REDIS SUPPORT
======================================================================

Redis is used for:

- Multi-worker job queues.
- Cross-worker cancellation.
- Redis components.
- Optional memory or data integrations.
- Queue monitoring.

The deployment documentation shows Redis as the queue backend when multiple
SomaUDF workers are used.


======================================================================
86. MULTI-WORKER EXECUTION
======================================================================

The repository supports running multiple backend workers.

The documented configuration includes:

- Multiple Gunicorn workers.
- Preloading.
- Redis job queue.
- Redis cancellation channel.
- PostgreSQL database.
- Shared configuration volume.

Multi-worker execution permits:

- More concurrent requests.
- Jobs distributed across workers.
- Cross-worker build cancellation.
- Shared persistent state.

It requires correctly configured shared infrastructure.


======================================================================
87. JOB QUEUE
======================================================================

The backend contains job-queue services and monitoring.

Relevant areas:

- services/job_queue
- services/jobs
- monitor API
- Redis queue configuration
- limited background tasks

The job queue handles work that should not remain tied directly to one HTTP
request.

The queue can expose information such as:

- Backend type.
- Active jobs.
- Background-task count.
- Cancellation dispatcher status.
- Cancellation statistics.


======================================================================
88. MONITORING
======================================================================

The backend exposes monitoring APIs.

Examples in the route structure include:

- Job queue.
- Builds.
- Tasks.
- Transactions.
- Component information.
- Version information.

The deployment configuration includes Prometheus support.

Monitoring can be used to inspect:

- Running jobs.
- Queue state.
- System behavior.
- Build activity.
- Operational health.


======================================================================
89. HEALTH CHECKS
======================================================================

The backend includes a health-check router.

The frontend App Wrapper includes a health-check hook.

Health checks help the UI determine whether:

- The backend is available.
- The application is ready.
- Startup has completed.
- Services are responding.


======================================================================
90. LOGGING
======================================================================

The repository includes:

- Log APIs.
- Logging service.
- Frontend log displays.
- Node-level build logs.
- Documentation for logging.
- Grafana/Loki observability documentation.

Logs can be associated with:

- Flow runs.
- Nodes.
- Outputs.
- Backend services.
- Errors.
- Execution events.


======================================================================
91. TRACES
======================================================================

SomaUDF includes a tracing subsystem.

Relevant areas:

- api/v1/traces.py
- services/tracing
- FlowPage TraceComponent
- FlowInsightsContent
- traces documentation

Trace capabilities include:

- Listing traces.
- Retrieving traces.
- Deleting traces.
- Viewing flow activity.
- Inspecting execution details.
- Displaying embedded insights in the flow page.

A trace helps developers understand how a flow executed.


======================================================================
92. OBSERVABILITY INTEGRATIONS
======================================================================

Repository documentation includes integrations for:

- LangSmith.
- LangFuse.
- LangWatch.
- Arize.
- Instana/Traceloop.
- OpenLayer.
- Opik.
- Grafana/Loki.

These integrations can collect:

- Model calls.
- Traces.
- Latency.
- Errors.
- Inputs.
- Outputs.
- Execution metadata.

They require separate configuration and may involve sending data to external
services.


======================================================================
93. FLOW EVENTS
======================================================================

The backend has a flow-events service and API.

Flow events can represent activity related to:

- Execution.
- Webhooks.
- Builds.
- Component updates.
- Status changes.

The frontend subscribes to relevant event streams to update the user interface.


======================================================================
94. TRANSACTIONS
======================================================================

The backend includes a transaction service and monitoring route.

Transactions help record or coordinate state-changing operations.

The exact transaction schema and uses vary across flow execution and backend
services.


======================================================================
95. CACHE SERVICES
======================================================================

The backend includes services for:

- Cache.
- Shared component cache.

Caching can avoid repeatedly loading or reconstructing expensive shared
objects.

Shared-component caching must be used carefully because components can hold
state or resources.


======================================================================
96. FILE AND OBJECT STORAGE SERVICES
======================================================================

The backend has a storage-service abstraction.

This permits different implementations for storing:

- Uploaded files.
- Generated files.
- Images.
- Project resources.
- Flow-related artefacts.

Actual persistence depends on environment configuration.


======================================================================
97. SERIALIZATION
======================================================================

The repository contains serialization and import infrastructure.

Serialization converts flow and component objects into data that can be:

- Stored.
- Returned through APIs.
- Exported.
- Imported.
- Reconstructed.

Graph serialization includes nodes, edges, settings, and metadata.


======================================================================
98. FLOW RECONSTRUCTION
======================================================================

The v2 API contains workflow reconstruction logic.

This is used to rebuild an executable or visual workflow representation from
stored or API-supplied workflow information.

Reconstruction is important for:

- Loading flows.
- API compatibility.
- Import.
- Version recovery.
- Workflow execution.


======================================================================
99. INPUTS AND OUTPUTS
======================================================================

Flows can expose defined inputs and outputs.

The frontend FlowPage retrieves the current flow’s:

- Inputs.
- Outputs.

Inputs may include:

- Chat text.
- Data.
- Files.
- Parameters.
- Session information.

Outputs may include:

- Text.
- Messages.
- Data.
- Files.
- Structured objects.
- Tool results.

These definitions are used by:

- Playground.
- APIs.
- Embedding.
- MCP.
- Workflow execution.


======================================================================
100. STRUCTURED OUTPUT
======================================================================

The repository includes a Structured Output component.

It is used when a model or flow should return information in a defined shape
rather than arbitrary text.

Example:

{
  "customer_name": "...",
  "priority": "...",
  "summary": "..."
}

Structured output is useful for:

- APIs.
- Automation.
- Tool calls.
- Database insertion.
- Reliable downstream processing.


======================================================================
101. OUTPUT PARSERS
======================================================================

The component library contains output-parser functionality.

Parsers convert model or text output into:

- Structured objects.
- Lists.
- Fields.
- Validated formats.
- Data records.

A parser does not guarantee that the original model response is correct.
It only attempts to interpret or validate its format.


======================================================================
102. SMART TRANSFORM
======================================================================

The Smart Transform component is intended to transform data using configured
logic, potentially with model assistance depending on its implementation.

It is useful for:

- Reformatting data.
- Mapping fields.
- Extracting values.
- Preparing downstream inputs.


======================================================================
103. SMART ROUTER
======================================================================

The Smart Router component directs an input to an appropriate branch.

Example:

Incoming request
    ├── Billing branch
    ├── Technical-support branch
    └── Sales branch

Routing may depend on configured rules or model-driven classification.


======================================================================
104. IF/ELSE
======================================================================

The If/Else component provides deterministic branching.

Example:

If score > threshold
    → Route A
Else
    → Route B

This is preferable to model-based routing when the condition is explicit and
deterministic.


======================================================================
105. LOOP
======================================================================

The Loop component repeats work over data or until its configured behavior
finishes.

Possible uses:

- Process every item in a list.
- Repeatedly transform data.
- Iterate over records.
- Run a repeated sub-process.

Developers must prevent:

- Infinite loops.
- Excessive model calls.
- Unbounded API usage.
- Large memory growth.


======================================================================
106. BATCH RUN
======================================================================

Batch Run allows a flow or component to process multiple inputs.

This is useful for:

- Many documents.
- Many questions.
- Many rows.
- Evaluation datasets.
- Repeated transformations.

Batch processing can increase:

- Cost.
- Latency.
- Rate-limit pressure.
- Memory use.


======================================================================
107. NOTIFY AND LISTEN
======================================================================

Notify and Listen components support event-like flow interaction.

One part can emit or notify.
Another part can wait or listen.

These can be used for:

- Coordination.
- Triggering.
- Asynchronous patterns.
- Passing signals between flow areas.


======================================================================
108. POLICIES
======================================================================

The repository contains a Policies component.

Policies can be used to define rules around application behavior.

The precise enforcement depends on:

- How the policy component is configured.
- Where it appears in the graph.
- What downstream components do with its result.

A policy node is not automatically a complete platform-wide security policy
engine.


======================================================================
109. GUARDRAILS
======================================================================

The component library includes Guardrails.

Guardrail components can inspect or constrain:

- Inputs.
- Outputs.
- Model responses.
- Content.

Guardrails are part of a flow.
They are only effective where they are correctly placed and executed.

They do not change the repository’s broader security limitation that arbitrary
custom code can access the backend environment.


======================================================================
110. API REQUEST COMPONENT
======================================================================

The API Request component allows a flow to call HTTP APIs.

Typical configurable values can include:

- URL.
- Method.
- Headers.
- Query parameters.
- Body.
- Authentication-related fields.
- Response handling.

Because it can access networks reachable from the backend, it must be treated
as a powerful component.


======================================================================
111. SQL DATABASE COMPONENT
======================================================================

The SQL Database component allows flows to work with SQL databases.

Potential actions depend on configuration and may include:

- Querying.
- Reading records.
- Running statements.

Database credentials and permissions determine the real level of access.

The repository’s security guidance warns that users can access underlying
database connections and system resources.


======================================================================
112. FILE-SYSTEM COMPONENTS
======================================================================

The repository contains:

- File System.
- Read File.
- Write File.

These components can interact with files available to the backend process.

Their access is governed by operating-system and container permissions, not by
strong tenant isolation inside SomaUDF.


======================================================================
113. URL AND WEB SEARCH COMPONENTS
======================================================================

The component library supports:

- URL handling.
- Web search.
- Search-provider integrations.
- Web extraction.
- Crawling-related integrations.
- Document loading from web sources.

These components may make external network calls and require credentials.


======================================================================
114. DATA OPERATIONS
======================================================================

Data-operation components can:

- Create data.
- Transform data.
- Select fields.
- Merge or manipulate records.
- Convert values.
- Prepare information for models or tools.

They are useful for building workflows without writing all transformation code
manually.


======================================================================
115. DATAFRAME OPERATIONS
======================================================================

DataFrame components work with table-like data.

Possible uses:

- Filtering rows.
- Selecting columns.
- Transforming tables.
- Preparing records.
- Passing data into models.
- Converting results.

The exact operations depend on the included component implementation.


======================================================================
116. MOCK DATA
======================================================================

Mock Data creates sample data for testing.

This allows developers to:

- Test a flow before connecting a real source.
- Verify data formats.
- Demonstrate a workflow.
- Isolate downstream components.


======================================================================
117. CURRENT DATE
======================================================================

The Current Date component supplies current date or time-related information
to a flow.

This is useful for prompts, reports, or date-sensitive processing.


======================================================================
118. CALCULATOR
======================================================================

The Calculator component provides calculation functionality.

It can be attached as:

- A normal flow step.
- A tool for an agent.

Using a dedicated calculator can be more reliable than asking a language model
to perform arithmetic directly.


======================================================================
119. PARSER
======================================================================

The Parser component interprets input content into a target form.

It can be used for:

- Structured text.
- Document content.
- Lists.
- Records.
- Model output.

Parsing is distinct from language-model reasoning.


======================================================================
120. TEXT OPERATIONS
======================================================================

Text-operation components support transformations such as:

- Combining text.
- Cleaning text.
- Formatting text.
- Selecting or replacing sections.
- Preparing prompts.
- Processing model responses.


======================================================================
121. TYPE CONVERSION
======================================================================

Type Convert changes information from one supported data form to another.

Example:

Text
→ Data

or:

Data
→ Message

This helps connect components whose expected types differ.


======================================================================
122. PROMPTS
======================================================================

Prompt components build instructions or messages sent to models.

A prompt can include:

- Fixed instructions.
- Connected variables.
- User input.
- Retrieved context.
- Formatted data.
- Conversation information.

Prompt components make model instructions visible and reusable in the flow.


======================================================================
123. CHAT INPUT AND CHAT OUTPUT
======================================================================

Chat Input receives a user message.

Chat Output returns a response in chat form.

These components allow a flow to operate in the Playground as a conversational
application.

A flow without the expected chat components may still run through APIs, but
will not necessarily behave as a Playground chatbot.


======================================================================
124. MESSAGE HISTORY
======================================================================

Message History retrieves or works with previous messages.

It enables:

- Context-aware chat.
- Session continuity.
- Memory-based agents.
- Conversation display.

Message history must be associated with the correct session to avoid mixing
users or conversations.


======================================================================
125. VOICE MODE
======================================================================

The repository contains voice-mode support.

Relevant areas:

- api/v1/voice_mode.py
- voiceStore.ts
- voice-mode documentation
- audio optional dependencies
- ElevenLabs voice ID endpoint
- WebRTC VAD optional package

Voice capabilities can include:

- Voice input.
- Voice activity detection.
- Voice output.
- Voice-provider selection.
- Voice-session state.

Voice mode depends on configured providers and optional dependencies.


======================================================================
126. FILE PREVIEW AND OUTPUT VIEWING
======================================================================

The Generic Node includes an output modal with multiple output views.

The frontend also includes libraries for viewing:

- JSON.
- Code.
- PDFs.
- Large images.
- Tables.
- Text.

Node outputs can be inspected without leaving the flow canvas.

The exact viewer used depends on output type.


======================================================================
127. IMAGE VIEWING
======================================================================

The frontend includes OpenSeadragon and image-related routes.

This supports viewing large or zoomable images associated with flow files or
outputs.


======================================================================
128. PDF VIEWING
======================================================================

The frontend includes react-pdf.

PDF outputs or uploaded files can therefore be rendered in supported UI
contexts.


======================================================================
129. TABLE VIEWING
======================================================================

The frontend uses AG Grid.

This supports displaying structured tabular information with features commonly
needed for larger result sets.


======================================================================
130. CODE AND JSON VIEWING
======================================================================

The frontend contains:

- Ace editor.
- Syntax highlighting.
- JSON editor.
- Markdown renderer.

These support inspecting and editing technical outputs and configuration.


======================================================================
131. MARKDOWN
======================================================================

The frontend includes:

- react-markdown.
- GitHub-flavored Markdown.
- Mathematical-expression support.
- Sanitization-related packages.
- Raw HTML processing with sanitization controls.

This allows model and flow output to be rendered as formatted content.


======================================================================
132. INTERNATIONALIZATION
======================================================================

The frontend uses i18next and includes locale directories.

This enables translated UI text and language-specific presentation.

The backend also includes locales and language-related endpoints.


======================================================================
133. THEMING AND DESIGN SYSTEM
======================================================================

The repository contains a design specification in:

DESIGN.md

It defines:

- Color tokens.
- Typography.
- Status colors.
- Node colors.
- Canvas colors.
- Data-type colors.
- Note colors.
- Sidebar colors.
- Semantic states.
- Brand-specific colors.

The main stated style is:

- White and black core palette.
- Zinc and neutral colors.
- Colored semantic accents.
- Distinct colors for data types and execution status.


======================================================================
134. DARK MODE
======================================================================

The frontend contains:

- darkStore.ts
- Dark-mode-aware styling.
- Sidebar dark colors.
- Theme-related components.

This allows the interface to switch between light and dark presentation.


======================================================================
135. RESPONSIVE AND MOBILE BEHAVIOR
======================================================================

The FlowPage checks whether the device is mobile.

The application contains responsive components and alternate sidebar behavior.

Complex flow editing remains naturally better suited to larger screens.


======================================================================
136. KEYBOARD SHORTCUTS
======================================================================

The repository includes:

- Shortcut store.
- Shortcuts settings page.
- Flow hotkeys.
- Assistant shortcut.
- Escape behavior.
- Tests for shortcuts and FlowPage hotkeys.

Users can configure or use shortcuts for common actions.


======================================================================
137. STATE MANAGEMENT
======================================================================

The frontend uses Zustand stores.

Important stores include:

- flowStore.
- flowsManagerStore.
- playgroundStore.
- messagesStore.
- authStore.
- typesStore.
- globalVariablesStore.
- assistantManagerStore.
- foldersStore.
- voiceStore.
- versionPreviewStore.
- tweaksStore.
- shortcuts.
- utilityStore.
- alertStore.
- darkStore.
- sessionManagerStore.

Each store holds a specific area of application state.


======================================================================
138. FLOW STORE
======================================================================

flowStore.ts holds live flow-builder state.

It includes concepts such as:

- Nodes.
- Edges.
- Current flow.
- Build state.
- Flow pool.
- Inputs.
- Outputs.
- Node freezing.
- Logs.
- Build results.
- Stop-building behavior.
- Canvas-page state.

This is the immediate working state of the visual editor.


======================================================================
139. FLOWS MANAGER STORE
======================================================================

flowsManagerStore manages the wider flow collection.

It tracks concepts such as:

- Available flows.
- Current flow ID.
- Saved current flow.
- Auto-save state.
- Flow selection.
- Flow retrieval and organization.


======================================================================
140. TYPES STORE
======================================================================

typesStore keeps component type information retrieved from the backend.

The FlowPage loads types when no types are currently available.

This allows the frontend to know:

- Which components exist.
- Their inputs.
- Their outputs.
- Their categories.
- Their templates.
- Their field definitions.


======================================================================
141. TWEAKS
======================================================================

SomaUDF supports tweaks.

A tweak is a temporary runtime override for a component setting.

Example:

Saved model temperature = 0.2

Runtime tweak:
temperature = 0.7

The saved flow can remain unchanged while one execution uses a different
value.

Tweaks are useful through APIs and testing but must be validated carefully.


======================================================================
142. ALERTS
======================================================================

The frontend includes an alert store and alert components.

Alerts display:

- Success.
- Failure.
- Warnings.
- Informational feedback.

Examples include:

- Flow saved.
- Build failed.
- Validation error.
- Upload result.


======================================================================
143. ERROR BOUNDARIES
======================================================================

The frontend includes React Error Boundary support.

This helps prevent one rendering failure from crashing the entire interface.

Backend errors are still handled separately through API responses and logs.


======================================================================
144. FRONTEND API LAYER
======================================================================

The frontend uses a controller and query structure under:

src/frontend/src/controllers/API

It includes:

- Query hooks.
- Mutation hooks.
- Flow APIs.
- Vertex APIs.
- File APIs.
- Model-provider APIs.
- User APIs.
- Settings APIs.

TanStack React Query provides:

- Caching.
- Loading state.
- Error state.
- Refetching.
- Mutations.
- Request synchronization.


======================================================================
145. API V1
======================================================================

The backend’s v1 API contains routes for:

- API keys.
- Authentication.
- Authorization audits.
- Roles.
- Role assignments.
- Teams.
- Shares.
- Build.
- Callback.
- Chat.
- Deployments.
- Endpoints.
- Extensions.
- Files.
- Flow events.
- Flow versions.
- Flows.
- Folders.
- Global variable defaults.
- Knowledge bases.
- Login.
- MCP.
- MCP projects.
- Memories.
- Model options.
- Models.
- Monitoring.
- OpenAI responses.
- Projects.
- Project files.
- Starter projects.
- Store.
- Traces.
- Users.
- Validation.
- Variables.
- Voice mode.


======================================================================
146. API V2
======================================================================

The backend’s v2 API contains:

- Workflow APIs.
- Workflow reconstruction.
- MCP APIs.
- File APIs.
- Registration.
- Schemas.
- Converters.

V2 exists to provide a newer workflow-oriented interface while v1 remains
present.


======================================================================
147. FLOW VALIDATION
======================================================================

The backend contains a validation API.

The frontend also performs component and code validation.

Validation can identify:

- Invalid components.
- Missing fields.
- Invalid provider settings.
- Broken code.
- Incompatible or incomplete graph definitions.
- Missing dependencies.

Passing validation does not prove that:

- External credentials work.
- External services are reachable.
- Model output is correct.
- Custom code is safe.


======================================================================
148. PROVIDER VALIDATION
======================================================================

The API includes provider-validation and connection-test routes.

These can verify:

- Whether provider configuration is present.
- Whether a selected service can be contacted.
- Whether credentials are accepted.
- Whether a provider is enabled.

Results depend on network access and provider availability.


======================================================================
149. DEFAULT MODELS
======================================================================

The API supports:

- Reading a default model.
- Setting a default model.
- Deleting or resetting a default model.

This allows a default provider/model choice to be reused by supported
components or interfaces.


======================================================================
150. MODEL OPTIONS
======================================================================

The backend supports endpoints for:

- Models.
- Enabled models.
- Enabled providers.
- Provider-variable mapping.
- Model lists.
- LLM lists.
- Embedding options.

This feeds model-selection interfaces.


======================================================================
151. CALLBACKS
======================================================================

The backend includes callback APIs.

Callbacks can be used for asynchronous or integration-driven behavior.

The exact callback semantics depend on the route and calling subsystem.


======================================================================
152. PUBLIC FLOWS
======================================================================

The backend includes public-flow routes.

These allow selected flows or temporary flows to be accessed without the same
editor context.

Public exposure must be secured externally and configured carefully.


======================================================================
153. COMPONENT ENDPOINTS
======================================================================

The API exposes component information through endpoints such as:

- List components.
- Retrieve a component.
- Create component-related records.
- Update component-related records.
- Detect component capabilities.
- Expand component definitions.

These APIs populate the frontend component catalogue and support custom
development.


======================================================================
154. COMPONENT DETECTIONS
======================================================================

The route list includes a detections endpoint.

This is used for detecting or interpreting component capabilities and metadata
according to backend component logic.


======================================================================
155. STORE LIKES
======================================================================

The backend contains user-like endpoints for store components.

A user can:

- Like a component.
- Retrieve liked items.

This supports discovery and popularity signals in the component store.


======================================================================
156. DEPENDENCY INSTALLATION
======================================================================

The repository supports installing custom dependencies.

This is required for custom components that rely on Python packages not
included in the base image.

Dependency installation creates security and reproducibility concerns:

- Package trust.
- Package versions.
- Network access.
- Build consistency.
- Supply-chain risk.


======================================================================
157. OPTIONAL DEPENDENCIES
======================================================================

The root package defines optional dependency groups for features such as:

- Docling.
- Docling chunking.
- Docling image description.
- Audio.
- Couchbase.
- Cassandra/Cassio.
- Local models.
- ClickHouse.
- NVIDIA ingestion.
- PostgreSQL.

A feature requiring an optional package will not work until that package group
is installed.


======================================================================
158. LOCAL MODELS
======================================================================

The optional local dependency group includes packages for:

- Sentence transformers.
- CTransformers.

The component tree also includes:

- Ollama.
- LM Studio.
- vLLM.
- Hugging Face.
- Local-model-related systems.

This permits some model execution without a hosted API, depending on hardware,
model files, and configuration.


======================================================================
159. SECURITY OVERRIDES IN DEPENDENCIES
======================================================================

The root project file pins or overrides several dependency versions for
security fixes.

Examples include:

- orjson.
- gunicorn.
- pypdf.
- nltk.
- Markdown.
- dynaconf.
- Pillow.
- Playwright.
- lxml.
- Mako.
- urllib3.
- python-liquid.

This shows active dependency-hardening effort.

It does not eliminate application-level risks from arbitrary code execution.


======================================================================
160. SECURITY SCANNING AND CI
======================================================================

The repository includes automated workflows for:

- CodeQL.
- Dependency updates.
- Linting.
- Python tests.
- TypeScript tests.
- Integration tests.
- Smoke tests.
- Stress tests.
- Migration checks.
- Database migration validation.
- Docker builds.
- Security-related regression tests.
- Coverage.
- Template tests.
- Extension migration checks.

This provides development quality controls around the codebase.


======================================================================
161. TESTING
======================================================================

The repository contains large test suites across:

- Backend.
- Frontend.
- Component framework.
- Bundles.
- SDK.
- Stepflow.

Testing types include:

- Unit tests.
- Integration tests.
- Security regression tests.
- Performance tests.
- Stress tests.
- Browser end-to-end tests.
- Component tests.
- Migration tests.
- Snapshot tests.
- Queue and cancellation tests.


======================================================================
162. FRONTEND TESTING
======================================================================

Frontend testing uses:

- Jest.
- React Testing Library.
- Playwright.
- Storybook.
- Chromatic configuration.

Tests cover areas such as:

- Flow store.
- Authentication store.
- Messages.
- Sessions.
- Shortcuts.
- Node handles.
- Note nodes.
- Canvas controls.
- Hotkeys.
- Assistant state.


======================================================================
163. BACKEND TESTING
======================================================================

Backend testing uses Pytest and related tools.

The configuration includes:

- Async tests.
- Test timeouts.
- Parallel test support.
- Coverage.
- Integration markers.
- Security markers.
- Benchmark support.
- Failure reproduction tools.
- Property-based testing.

Backend tests cover APIs, services, migrations, security regressions, and
runtime behavior.


======================================================================
164. PERFORMANCE AND STRESS TESTING
======================================================================

The repository contains:

- Locust tests.
- Performance-test directories.
- Stress-test directories.
- Nightly builds.
- Smoke tests.
- Worker and queue tests.

These are used to measure behavior under higher load.


======================================================================
165. CI/CD
======================================================================

The .github/workflows directory contains workflows for:

- Continuous integration.
- Releases.
- Nightly builds.
- Docker builds.
- Documentation deployment.
- Storybook deployment.
- Linting.
- Auto-formatting.
- Security analysis.
- Migration validation.
- Cross-platform testing.
- Release bundles.
- Regression checks.

This automates code validation and packaging.


======================================================================
166. DOCUMENTATION SYSTEM
======================================================================

The repository includes a Docusaurus documentation site.

Relevant location:

docs

It contains:

- 200+ Markdown or MDX documentation files.
- API reference.
- Component documentation.
- Agent documentation.
- MCP documentation.
- Deployment documentation.
- Tutorials.
- Development guides.
- Generated OpenAPI files.
- Versioned documentation.
- Search-oriented LLM documentation files.


======================================================================
167. OPENAPI
======================================================================

The docs directory includes generated OpenAPI specifications:

- docs/openapi/openapi.json
- docs/openapi/somaudf-workflows-openapi.json

The repository also includes scripts for generating and fetching OpenAPI
definitions.

These specifications describe API contracts for programmatic clients.


======================================================================
168. TYPESCRIPT CLIENT
======================================================================

Documentation includes a TypeScript client reference.

This gives JavaScript or TypeScript applications a structured way to call
SomaUDF services.


======================================================================
169. DEVOPS SDK
======================================================================

The documentation includes a flow DevOps SDK.

This supports managing flows through development and deployment pipelines.

Exact features depend on the SDK and API methods exposed in the included code.


======================================================================
170. DEPLOYMENT TARGETS DOCUMENTED IN THE REPOSITORY
======================================================================

The repository contains deployment material for:

- Docker.
- Docker Compose.
- Kubernetes development.
- Kubernetes production.
- GCP.
- Hugging Face Spaces.
- Railway.
- Render.
- Nginx with SSL.
- Caddy.
- Public servers.
- Multi-worker servers.
- Watsonx Orchestrate.
- Development containers.

Documentation does not mean every target is equally maintained or requires
no adaptation.


======================================================================
171. KUBERNETES
======================================================================

The documentation contains separate Kubernetes guidance for:

- Development.
- Production.
- Security best practices.

Kubernetes can provide infrastructure-level isolation that SomaUDF itself does
not provide between untrusted tenants.


======================================================================
172. REVERSE PROXY
======================================================================

The repository includes configurations or guidance for:

- Nginx.
- Caddy.
- SSL/TLS termination.
- Public-server deployment.

A reverse proxy can provide:

- HTTPS.
- Request limits.
- Authentication integration.
- Header controls.
- Routing.
- Domain configuration.


======================================================================
173. CONFIGURATION
======================================================================

SomaUDF can be configured through:

- Environment variables.
- CLI options.
- Configuration directory.
- Database URL.
- Worker count.
- Queue type.
- Redis URL.
- Authentication settings.
- Superuser settings.
- Feature flags.
- Storage settings.
- Provider variables.


======================================================================
174. FEATURE FLAGS
======================================================================

The frontend contains customization feature flags.

Examples visible in the route configuration include:

- ENABLE_CUSTOM_PARAM.
- ENABLE_FILE_MANAGEMENT.
- ENABLE_KNOWLEDGE_BASES.
- ENABLE_NEW_SIDEBAR.

Feature flags control whether parts of the UI are enabled.


======================================================================
175. CUSTOMIZATION
======================================================================

The frontend has a dedicated customization area:

src/frontend/src/customization

It supports concepts such as:

- Custom dashboard wrappers.
- Custom routes.
- Navigation customization.
- Configuration constants.
- Feature flags.
- Custom route stores.

This permits organizations to change or extend the application shell.


======================================================================
176. PLUGGABLE SERVICES
======================================================================

The repository includes pluggable-service material under the LFX area.

Backend services are structured through service abstractions, including:

- Database.
- Storage.
- Cache.
- Session.
- Settings.
- Job queue.
- Memory.
- Tracing.
- Authentication.
- Authorization.

This architecture supports swapping implementations in configured deployments.


======================================================================
177. DESKTOP VERSUS SERVER
======================================================================

The same flow concepts can be used in:

- Local package installation.
- Desktop distribution.
- Docker server.
- Multi-worker server.
- Cloud deployment.

Capabilities may differ because:

- Desktop has local limitations.
- Shared playground availability differs.
- External services require network access.
- Multi-worker execution requires shared infrastructure.


======================================================================
178. WHAT SOMAUDF IS GOOD AT
======================================================================

Based on the attached repository, SomaUDF is designed well for:

- Rapid AI prototyping.
- Visual workflow design.
- LLM experimentation.
- Agent building.
- Tool orchestration.
- RAG.
- Knowledge-base applications.
- Chat applications.
- API-backed AI services.
- MCP tools.
- Custom Python integrations.
- Local or self-hosted model use.
- Flow reuse.
- Testing individual components.
- Debugging through traces and logs.
- Turning visual flows into callable services.


======================================================================
179. WHAT SOMAUDF IS NOT
======================================================================

The attached repository does not support describing SomaUDF as:

- A secure sandbox for arbitrary untrusted users.
- A strong multi-tenant isolation platform.
- A system that prevents custom components from accessing the host.
- A platform where visual permissions alone protect system resources.
- A fully deterministic AI engine.
- A system that makes model output automatically correct.
- A system where all integrations work without credentials.
- A platform where every component is available offline.
- A replacement for infrastructure security.
- A workflow engine with automatic business-level approval controls built into
  every node.
- A guaranteed autonomous-agent safety framework.


======================================================================
180. CRITICAL SECURITY REALITY
======================================================================

This is the most important technical fact in the repository.

The official security document states that SomaUDF:

- Is an IDE.
- Is a code-execution platform.
- Allows arbitrary Python code.
- Gives that code access to the backend process.
- Allows access to the filesystem.
- Allows access to reachable networks.
- Does not enforce isolation between users in one process.
- Does not restrict local disk or network access by default.
- Uses flow visibility and user controls mainly for usability rather than
  strong execution isolation.
- Relies on infrastructure isolation for multi-tenant deployments.

Therefore:

Do not give untrusted users access to one shared SomaUDF runtime.

Do not assume that hiding a flow prevents a user’s Python code from reaching
shared resources.

Do not run untrusted custom or model-generated code on a sensitive host.

Use:

- Separate processes.
- Separate containers.
- Separate writable storage.
- Network isolation.
- Database isolation.
- Restricted credentials.
- API gateways.
- Reverse proxies.
- Input and output sanitization.
- Infrastructure policies.


======================================================================
181. BLOCKING CUSTOM COMPONENTS
======================================================================

The documentation includes a deployment option for blocking custom components.

This is useful where:

- Users should not run arbitrary Python.
- Only approved components should be available.
- Model-generated code must not execute.
- The deployment is exposed to less trusted users.

Blocking custom components reduces risk but does not automatically make every
other component harmless.


======================================================================
182. MULTI-TENANT DEPLOYMENT REQUIREMENTS
======================================================================

The repository’s security documentation states that third-party or shared
deployments should use external isolation.

Required infrastructure controls include:

- Process-level isolation.
- Disk-level isolation.
- Network-level isolation.
- Database-level isolation.
- External authentication and authorization.
- Restricted credentials.
- Separate tenant resources.

One SomaUDF process should not be treated as a secure boundary between hostile
tenants.


======================================================================
183. INPUT SECURITY
======================================================================

The security documentation recommends:

- Sanitizing inputs.
- Protecting against XSS.
- Protecting against injection.
- Protecting regex use against ReDoS.
- Securing data at rest.
- Securing data in transit.
- Using secure API gateways.

This responsibility remains with the deploying organization.


======================================================================
184. DATA PRIVACY
======================================================================

SomaUDF can send data to:

- Model providers.
- Search services.
- Observability systems.
- Vector databases.
- MCP servers.
- APIs.
- External tools.

The developer must inspect every connected component to understand where data
will go.

A visual flow does not automatically provide data-loss prevention.


======================================================================
185. SECRETS
======================================================================

Secrets can be stored or referenced through:

- Global variables.
- Environment variables.
- Provider settings.
- API-key configuration.
- Component fields.

Because custom code has backend access, secrets accessible to the SomaUDF
process may also be accessible to custom components.

Sensitive deployments must isolate credentials by process and tenant.


======================================================================
186. COMPONENT TRUST
======================================================================

Every component should be treated according to its source and behavior.

A component may:

- Call external APIs.
- Read files.
- Write files.
- Execute Python.
- Query databases.
- Load packages.
- Generate code.
- Invoke tools.
- Contact model providers.

Installing a component is equivalent to adding executable application code.


======================================================================
187. MODEL-GENERATED CODE
======================================================================

The repository warns that some components can use AI-generated code and then
execute it.

This creates risk from:

- Incorrect code.
- Prompt injection.
- Malicious input.
- Unexpected file access.
- Unexpected network access.
- Excessive resource use.

Such flows should run in isolated containers with minimal permissions.


======================================================================
188. FLOW VISIBILITY IS NOT EXECUTION ISOLATION
======================================================================

A user being unable to see another user’s flow does not guarantee that their
custom code cannot access shared:

- Files.
- Networks.
- Databases.
- Environment variables.
- System processes.

Visibility controls and runtime isolation are separate problems.


======================================================================
189. SIMPLE MENTAL MODEL FOR DEVELOPERS
======================================================================

Think of SomaUDF as five things working together:

1. CANVAS
   The XYFlow screen where nodes are arranged.

2. COMPONENT LIBRARY
   The Python building blocks that perform work.

3. GRAPH RUNTIME
   The backend that follows connections and executes components.

4. SERVICE LAYER
   APIs, files, users, variables, memory, knowledge, jobs, traces, and storage.

5. DEPLOYMENT ENVIRONMENT
   The machine or containers that determine real security and scalability.


======================================================================
190. EXACT FLOW LIFECYCLE
======================================================================

The practical flow lifecycle is:

1. User opens or creates a flow.
2. Frontend retrieves available component types.
3. User adds components to the XYFlow canvas.
4. Frontend creates node objects.
5. User configures node fields.
6. User connects compatible handles.
7. Frontend stores edges.
8. User saves the flow.
9. Backend stores the serialized graph.
10. User opens the Playground or calls an API.
11. Backend reconstructs the graph.
12. Backend validates and prepares components.
13. Graph runtime determines execution order.
14. Ready components execute.
15. Outputs move to connected inputs.
16. Node events and logs stream back.
17. Frontend updates build status.
18. Final outputs are returned.
19. Messages, traces, files, or memory may be stored.
20. The flow can be called again through UI, API, webhook, MCP, or another flow.


======================================================================
191. SIMPLE EXAMPLE: CHATBOT
======================================================================

Nodes:

Chat Input
→ Prompt
→ Model
→ Chat Output

What happens:

1. User types a message.
2. Chat Input produces a Message value.
3. Prompt combines the message with instructions.
4. Model receives the final prompt.
5. Model generates text.
6. Chat Output displays the text.
7. The message may be stored in session history.


======================================================================
192. SIMPLE EXAMPLE: RAG
======================================================================

Ingestion flow:

File
→ Parser
→ Text Splitter
→ Embedding Model
→ Vector Store

Question flow:

Chat Input
→ Retriever
→ Prompt
→ Model
→ Chat Output

What happens:

1. Documents are loaded.
2. Documents are split into chunks.
3. Embeddings are generated.
4. Chunks are stored.
5. User asks a question.
6. Similar chunks are retrieved.
7. Relevant chunks are included in the model prompt.
8. Model generates an answer.


======================================================================
193. SIMPLE EXAMPLE: AGENT
======================================================================

Nodes:

Chat Input
→ Agent
    ├── Calculator
    ├── Web Search
    ├── API Request
    └── Memory
→ Chat Output

What happens:

1. User sends a request.
2. Agent receives the request.
3. Agent decides whether a tool is needed.
4. Tool executes.
5. Tool result returns to the Agent.
6. Agent creates the final answer.
7. Playground shows tool calls and output.


======================================================================
194. SIMPLE EXAMPLE: MCP TOOL
======================================================================

Flow:

Input
→ Processing Components
→ Output

Publication:

Flow
→ MCP Server
→ External MCP Client

What happens:

1. Flow is exposed as an MCP tool.
2. External client discovers the tool.
3. Client sends tool parameters.
4. SomaUDF runs the flow.
5. Flow output is returned to the client.


======================================================================
195. SIMPLE EXAMPLE: CALLING ANOTHER FLOW
======================================================================

Parent Flow:

Input
→ Run Flow
→ Output

Child Flow:

Input
→ Specialist processing
→ Output

What happens:

1. Parent flow receives input.
2. Run Flow calls the child flow.
3. Child flow processes the input.
4. Child result returns to the parent.
5. Parent continues.


======================================================================
196. SIMPLE EXAMPLE: API AUTOMATION
======================================================================

Webhook
→ Parse Data
→ If/Else
→ API Request
→ Structured Output

What happens:

1. External system calls a webhook.
2. Input is parsed.
3. Rule chooses a branch.
4. API Request calls another service.
5. Result is converted into structured output.


======================================================================
197. SIMPLE EXAMPLE: DOCUMENT AGENT
======================================================================

Files
→ Knowledge Base
→ Agent
    ├── Knowledge Search
    ├── Calculator
    └── MCP Tool
→ Response

What happens:

1. Documents are ingested.
2. User asks a question.
3. Agent searches stored knowledge.
4. Agent may call another tool.
5. Agent returns a response using retrieved information.


======================================================================
198. WHAT A DEVELOPER MUST UNDERSTAND BEFORE MODIFYING SOMAUDF
======================================================================

A developer must understand these boundaries:

FRONTEND NODE
-------------

Only displays and configures a component.

PYTHON COMPONENT
----------------

Defines actual component behavior.

FLOW GRAPH
----------

Defines dependency and data movement.

BACKEND GRAPH RUNTIME
---------------------

Executes the component graph.

API
---

Allows external systems to trigger and manage flows.

JOB QUEUE
---------

Runs asynchronous or distributed work.

DATABASE
--------

Stores flow and application records.

OBJECT/FILE STORAGE
-------------------

Stores files and artifacts.

INFRASTRUCTURE
--------------

Provides real isolation, networking, and resource restrictions.


======================================================================
199. WHAT NOT TO DO
======================================================================

Do not:

- Put execution logic only inside the React node.
- Assume the node’s screen position determines execution.
- Directly call model providers from the browser when backend execution is
  expected.
- Store sensitive secrets in plain flow JSON.
- Treat visual flow locking as a security boundary.
- Allow untrusted users to share one unrestricted backend process.
- Run arbitrary generated Python on a sensitive host.
- Assume an imported flow contains safe code.
- Assume a component name fully describes its side effects.
- Enable every optional integration without reviewing its data movement.
- Remove backend validation because frontend validation exists.
- Assume retries are safe for state-changing API calls.
- Create recursive flow calls without limits.
- Create unbounded loops.
- expose a public flow without authentication, rate limiting, and input
  protection.
- send confidential information to observability providers without review.


======================================================================
200. WHAT IS ALREADY STRONG IN THIS CODEBASE
======================================================================

The attached repository already provides a broad foundation:

- Mature visual node editor.
- XYFlow canvas.
- Generic node system.
- Custom edges.
- Notes.
- Typed handles.
- Component catalogue.
- Hundreds of component files.
- Custom Python components.
- Agents.
- Tools.
- MCP client.
- MCP server.
- Memory.
- Knowledge bases.
- File ingestion.
- RAG.
- Multiple models.
- Multiple vector stores.
- Playground.
- Single-node testing.
- Flow APIs.
- Workflow API v2.
- Webhooks.
- Embedding options.
- Flow import and export.
- Flow versions.
- Projects.
- Folders.
- Files.
- Authentication.
- Roles.
- Teams.
- Sharing.
- Traces.
- Logs.
- Observability integrations.
- Voice mode.
- Docker.
- Kubernetes guidance.
- Multi-worker execution.
- Redis queue.
- Cancellation.
- PostgreSQL support.
- SDK.
- Stepflow package.
- Extensions.
- Bundles.
- Large automated test suite.
- Extensive documentation.


======================================================================
201. IMPORTANT CAPABILITIES NOT PROVEN AS COMPLETE BY THIS REPOSITORY
======================================================================

The attached code does not justify claiming that SomaUDF currently has all of
the following as complete native capabilities:

- Strong secure multi-tenant execution isolation.
- Per-node container sandboxing.
- Mandatory human-approval nodes for dangerous actions.
- Universal immutable workflow audit history.
- A built-in cybersecurity red-team system.
- A built-in security attack graph.
- A built-in enterprise policy compiler.
- Guaranteed self-healing agents.
- Fully autonomous safe Digital Workers.
- Automatic formal verification of flows.
- Guaranteed model-output correctness.
- Universal offline support for all integrations.
- Built-in NATS JetStream orchestration.
- Native Go execution engine.
- Native Milvus-only architecture.
- Built-in tenant-safe arbitrary-code execution.

These would require additional implementation beyond what is proven in the ZIP.


======================================================================
202. FINAL SIMPLE DEFINITION
======================================================================

SomaUDF is a Python-based visual AI application builder.

It uses XYFlow to display components as connected nodes.

The frontend lets users build and test flows.

The backend stores and executes those flows.

The component framework provides hundreds of AI, data, model, memory, search,
database, file, and integration building blocks.

Flows can be used through:

- The visual Playground.
- REST APIs.
- Webhooks.
- MCP.
- Embedded chat interfaces.
- Other flows.
- SDK-based applications.

Developers can extend SomaUDF using custom Python components and bundles.

The most important limitation is that SomaUDF executes real Python code with
access to the backend environment and does not itself provide strong isolation
between untrusted users.

THE SIMPLEST POSSIBLE SUMMARY:

XYFlow draws the application.

Components provide the abilities.

Connections define how data moves.

The backend executes the graph.

The Playground tests it.

APIs and MCP expose it.

Files, memory, and knowledge give it context.

Custom Python makes it extensible.

Infrastructure must make it secure.
```
