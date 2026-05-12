# Architecture Diagram

```mermaid
flowchart TD
    A[Raw Shell Input] --> B[Input and Normalization Layer]
    B --> C[Shell Parser and AST Builder]
    C --> D[Semantic Resolver]
    D --> E[Target and Context Resolver]
    D --> F[Behavior Classification Engine]
    E --> G[Risk Dimension Engine]
    F --> G
    H[Knowledge Plane<br/>grammar, command families, target taxonomy, risk rules] --> D
    H --> E
    H --> F
    H --> G
    G --> I[Policy and Decision Engine]
    G --> J[Explanation, Audit, and Feedback Layer]
    I --> J
    I --> K[Decision Output<br/>allow, warn, approve, sandbox, block]
```
