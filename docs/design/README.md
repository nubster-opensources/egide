# Design proposals

The pages in this folder describe features that **Egide does not implement**.
They are kept as a starting point for discussion, not as documentation of the
product. Each one may change, or be dropped, before anything ships.

For what Egide does today, read the rest of the documentation. For when each
feature is planned, read the [roadmap](../explanation/roadmap.md).

| Proposal | Roadmap status |
| --- | --- |
| [KMS engine: concepts](kms/concepts.md), [architecture](kms/architecture.md), [API](kms/api.md) | planned 0.6.0 |
| [High availability](high-availability.md) | planned 1.1.0 |
| [Kubernetes target deployment](kubernetes.md): Helm chart, shared storage, several replicas | planned, after 0.5.0 |
| [PKI engine: concepts](pki/concepts.md), [architecture](pki/architecture.md), [API](pki/api.md) | unscheduled |

## How to discuss a proposal

Open an issue that names the page and the section. A proposal becomes a
commitment only when it has a milestone, a design record in [docs/adr](../adr/README.md)
and, for security-relevant features, a threat model.
