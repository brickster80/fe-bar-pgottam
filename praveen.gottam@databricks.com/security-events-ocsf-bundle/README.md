# Security Events - OCSF & CrowdStrike (Genie Space Bundle)

A Declarative Automation Bundle that deploys a Genie agent for querying CrowdStrike Falcon EDR events normalized to [OCSF](https://schema.ocsf.io/) gold tables.

## OCSF Gold Tables

| OCSF Class | Table | Description |
|---|---|---|
| 4001 | `ocsf_network_activity` | Network connections, listeners, binds |
| 4003 | `ocsf_dns_activity` | DNS query events |
| 1007 | `ocsf_process_activity` | Process launch/terminate events |
| 1001 | `ocsf_file_activity` | File/directory creation events |

## Prerequisites

- Databricks CLI >= 0.230.0
- Access to `promachworkshop_catalog.events` schema
- A SQL warehouse (serverless or pro)

## Deploy

```bash
# Validate the bundle
databricks bundle validate

# Deploy to dev (default target)
databricks bundle deploy

# Deploy to production
databricks bundle deploy -t prod
```

## Configuration

Set the warehouse ID via variable override:

```bash
databricks bundle deploy -t prod --var warehouse_id=<your-warehouse-id>
```

## Structure

```
security-events-ocsf-bundle/
├── databricks.yml                    # Bundle configuration
├── security_events_ocsf.json         # Genie space definition (tables, questions, instructions)
└── README.md                         # This file
```
