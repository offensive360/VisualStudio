# Change Log

## 3.2.1 - 2026-12-18

### Fixed
- Symbolic links and junctions are no longer followed when a solution, project or folder is packed for scanning. A link is left out of the upload, together with everything it points to.

## 3.2.0 - 2026-11-29

### Fixed
- Opening **Tools > Options > Offensive360** for the first time after an installation no longer removes the list of suppressed findings of the open solution.
- A suppressed finding stays hidden in solution, project and file scans alike. The list is kept once per solution, in the solution folder, with paths relative to that folder.
- The **Offensive 360** window shows the list of findings in a docked window of normal height. Before, only the details area was visible.
- **View Fix** shows the severity, the file and line, the description and the recommendation of the finding itself. For finding types outside the built-in knowledge base it showed INFO, N/A and a general text.
- The message for a refused access token names the cause in plain words and the token page of the dashboard.

### Changed
- Findings in the **Offensive 360** window are listed most severe first.
- Suppressing a finding also removes it from the **Offensive 360** window at once.
- Installs on Visual Studio 2022 Community, Professional and Enterprise. Version number aligned with the Marketplace listing.
