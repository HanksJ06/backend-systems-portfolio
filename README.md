# Backend Data & Systems Scripting Portfolio

A collection of modular backend services, database optimization benchmarks, and Linux command-line utilities demonstrating clean schema design, efficient data structures, and production-ready error handling across **Python**, **C# (.NET)**, and **SQL**.

## Architecture & Modules

| Module | Tech Stack | Core Focus |
| :--- | :--- | :--- |
| **'01-log-analyzer-cli'** | Python, SQLite, Linux CLI, 'pytest' | Regex-based server log ingestion, indexed SQLite persistence, and top-K HTTP error aggregation. |
| **'02-inventory-api-service'** | C#, .NET 8 Web API, EF Core, SQLite | Object-oriented RESTful microservice with full CRUD endpoints, DTO validation, and structured exception handling. |
| **'03-sql-query-optimizer'** | SQL, Python, SQLite | Synthetic 100,000+ row data generation and 'EXPLAIN QUERY PLAN' latency benchmarks comparing unindexed joins against composite-indexed queries. |

## Engineering & AI-Assisted Workflow

This repository reflects an interative, human-verified development workflow:
* **Test-Driven Prototyping:** Leveraged AI tooling to generate synthetic log datasets and edge-case test suites (malformed payloads, boundary inputs, and concurrency scenarios) validated via 'pytest' and xUnit.
* **Security & Performance Verification: ** Audited all database interations to enforce parameterized quries (preventing SQL injection) and manually verified query execution plans and index selectivity under load.