# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0.12.02] - 2026-12-02

### Fixed

- Improved reliability for dumps made on slow networks

## [3.0.11.16] - 2026-11-16

### Fixed

- Attempt to fix network stalled errors on sign-ins API 

## [3.0.10.09] - 2026-10-09

### Added

- Added feature to retrieve cross-tenant basic information

## [3.0.09.28] - 2026-09-28

### Fixed

- Bugfix device code authentication method when no redirect URL is defined

## [3.0.09.10] - 2026-09-10

### Fixed

- Bugfix use of [KEEP_URL] parameter for relationships

## [3.0.09.09] - 2026-09-09

### Added

- Add POST requests for Exchange API (required to retrieve Application Access Policies)

## [3.0.08.26] - 2026-08-26

### Update

- Mise à jour des dépendances

## [3.0.08.25] - 2026-08-25

### Release

- Passage de la v3 en release stable

## [3.0.06.17-beta] - 2026-06-17

### Fixed

- Bugfix invalid number of errors in metadata

## [3.0.06.14-beta] - 2026-06-14

### Added/Changed/Fixed

- Improved token renewal handling during collection 
- Exchange Online API batching 
- API breaker for users permissionGrants API
- New telemetry metrics for debugging purpose 
- Add configurable limits for response workers to limit memory usage on initial peak 
- Work on the schema to reduce collect duration
- Bugfix invalid condition in groups relationships
- Add previously unciommited tests

## [3.0.06.09-beta] - 2026-06-09

### Added/Changed/Fixed

- Limit userAuthenticationMethods API calls when unecessary
- Fix cooldown/slot order bug
- Remove UrlRetryLimit cap for network throttling (HTTP 429) and use liveness ceilling instead 
- Add telemetry for easier debugging

## [3.0.06.07-beta] - 2026-06-07

### Added/Changed

- Complete rework with multiple improvements including:
    - Authentication ease and support for new modes
    - Complete UI rework for better readibility
    - Performance optimizations
    - Support for custom security attribute to identify emergency accounts

## [2.1.06.01] - 2026-06-01

### Fixed

- Bugfix prerequisites checks on duplicate permissions appearance for the application

## [2.0.11.13] - 2025-11-13

### Fixed

- Bugfix a parsing bug in the config-oradaz.xml file

## [2.0.10.13] - 2025-10-13

### Added/Changed

- Added the possibility to have Security Operator or Security Administrator roles instead of Security Reader

## [2.0.06.12] - 2025-06-12

### Fixed

- Bugfix prerequisites check when receiving HTTP Status code 429 - Too many requests

## [2.0.06.11] - 2025-06-11

### Added/Changed

- Added logs in prerequisites

## [2.0.05.26] - 2025-05-26

### Added/Changed

- Update schema to add PIM for groups APIs that require new permissions

## [2.0.04.14] - 2025-04-14

### Fixed

- Temporary bugfix for thread termination while a new authentication is required

## [2.0.01.28] - 2025-01-28

### Added/Changed

- Add ORADAZ version in first log to help debugging

## [2.0.01.27] - 2025-01-27

### Fixed

- Use FolderId instead of Identity in exchange_mailboxes_folders_permissions API to avoid invalid characters

## [2.0.01.23] - 2025-01-22

### Added/Changed

- Add Exchange mailbox folders permissions dump

## [2.0.01.22] - 2025-01-21

### Added/Changed

- Add missing log on writer for debugging purposes

## [2.0.01.21] - 2025-01-21

### Added/Changed

- Complete rework of ORADAZ

## [1.2.07.24] - 2024-07-24

### Fixed

- Concurrent write

## [1.1.12.06] - 2023-12-06

### Fixed

- Réauthentication process when a token is expired

## [1.1.02.23] - 2023-02-23

### Fixed

- Role check in prerequisites when role attribution is made on a user group

## [1.1.02.02] - 2023-02-02

### Added/Changed

- Support for unauthenticated proxy
- Support for Basic authentication based proxy

### Fixed

- Ask for a new authentication if token is expired

## [1.0.08.11] - 2022-11-08

### Added/Changed

- Initial version of ORADAZ
