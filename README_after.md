<p align="center"> 
  <!-- tool logo -->
  <!-- Media unavailable: original project logo is not included in the supplied archive. Add an authorized logo here when available. -->
</p>

<div align="center">

  <h1 align="center">ThreatCraft 2.0</h1>

  <p align="center">
    <a href="https://www.python.org/">
      <img src="https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=Python">
    </a>
    <a href="https://github.com/heeyapro">
      <img src="https://img.shields.io/badge/Github-35495E?logo=GitHub&style=for-the-badge">
    </a>
    <a href="https://graphviz.org/">
      <img src="https://img.shields.io/badge/Graphviz-installed-green?style=for-the-badge&logo=diagrams.net&logoColor=white">
    </a>
  </p>
<br><b>ThreatCraft 2.0</b> is a browser-based attack scenario generation tool that automatically <b>generates Data Flow Diagrams (DFDs) from State Machine Diagrams and Use Case documents</b>, and combines Unified Kill Chain (UKC)-guided <b>rule-based attack path discovery with optional LLM-assisted system-level review and functional-level scenario generation</b> for Automotive / Vehicle, ICS / OT, and Enterprise IT systems.
<br/>

<!-- (변경 사항) State Machince Diagram 과 Use Case 문서를 입력으로 받아 자동으로 DFD를 생성    -->

<br>
<h3 align="center">##Demo Video</h3>
<p align="center">
  <a href="https://youtu.be/axqmEQq6rQo">
  <img src="https://i.ytimg.com/vi/axqmEQq6rQo/hqdefault.jpg" alt="ThreatCraft Demo Video" width="850">
</a>
</p>


</br>
</div>

<!-- TABLE OF CONTENTS -->
<h2 id="table-of-contents"> :book: Table of Contents</h2>

<details open="open">
  <summary>Table of Contents</summary>
  <ol>
    <li><a href="#overview"> ➤ Overview</a></li>
    <li><a href="#project-files-description"> ➤ Project Files Description</a></li>
    <li><a href="#installation"> ➤ Installation</a></li>
    <li><a href="#usage-example"> ➤ Usage Example </a></li>
  </ol>
</details>

![-----------------------------------------------------](https://raw.githubusercontent.com/andreasbm/readme/master/assets/lines/solar.png)

<!-- OVERVIEW -->
<h2 id="overview"> :compass: Overview</h2>

<img src="asset/WorkFlow-1.png">

<!-- 
 (도희참고) 아키텍처 이미지 변경
-->

<p align="justify">

ThreatCraft 2.0 combines domain-specific rule-based attack graph generation with optional LLM-assisted analysis. The supplied workflow figure illustrates the automotive reasoning pipeline; the current web implementation also supports ICS and Enterprise IT, DFD generation, and saved-result loading. The analysis starts from a TM7 data flow diagram (DFD) or a DFD produced from a state machine and use case, and derives candidate attack paths under the selected target, trust boundary and attack mode. The resulting scenarios and risk assessments are analytical outputs, not proof that a vulnerability is exploitable in a deployed system.

</p>

---

### 📥 1. Input for Analysis

- 📌 <b>Input Data (DFD / System Description)</b>  
  → Load a `.tm7` file, select a target asset, trust boundary and attack mode (`remote`, `adjacent`, `local`, or `physical`), and configure maximum depth and path count.  
  → Alternatively, use **Generate DFD** with a Papyrus UML/XMI or JSON state machine, a use case TXT file and an OpenAI API key; review candidate trust boundaries and transfer the generated DFD into analysis settings.

---

### 🔁 2. Rule-Based Engine Layer

<p align="justify">

The rule-based pipeline processes the selected domain and system model as follows:

</p>


- 📌 <b>Rule-Based Attack Engine</b>  
  → Constructs candidate attack paths using:
  - Domain-specific asset-to-threat, threat-to-tactic and attack-vector libraries
  - Asset and threat dependency constraints; DFD dependency review when a policy is configured
  - Unified Kill Chain (UKC) phase structuring and path enumeration  
  → The web server invokes the corresponding domain backend and opens the asset implementation mapping step.

- 📌 <b>Risk Assessment Module</b>  
  → Evaluates modelled threats and paths using:
  - Attack feasibility and attack-vector metadata
  - Domain impact mappings and the shared impact–feasibility risk matrix; automotive impact uses Safety, Financial, Operational and Privacy (SFOP)

---

### 🤖 3. LLM-Guided Threat Refinement Layer

<p align="justify">

The rule-based results and implementation-specific asset mappings provide context for optional LLM analysis. GPT, Gemini etc are selectable providers; the two agents run in the following logical order.

</p>

- 📌 <b>Generator Agent</b>  
  → Agent 2 uses the system-level review and mapped implementation details to generate functional-level threat scenarios.  
  → Incorporates available CWE/CVE references and relevant asset properties; candidate references do not establish actual applicability.

- 📌 <b>Reviewer Agent</b>  
  → Agent 1 reviews enumerated UKC attack paths at the system level and produces path narratives and recommendations.  
  → Its review informs Agent 2. The tool can retain rule-based outputs when AI analysis is skipped or incomplete.

---

### 📊 4. Analysis Result

<p align="justify">

The web application presents analysis results and saves available artifacts in a timestamped run directory (by default `web_output/`):

</p>

- 🧩 Functional-level scenarios and system-level reviews when AI analysis succeeds (`llm_analysis.json`)
- 🧩 Rule-based attack graph (`attack_graph.png`) and enumerated paths (`attack_paths.json`, `attack_paths.csv`)
- 🧩 Model-based impact, feasibility and risk results in the analysis and report
- 🧩 Asset-level threat/CWE/CVE mappings, DFD dependency review (`dfd_review.json` when saved), HTML report and PDF when conversion succeeds

→ Completed or partial runs can be reopened using **Load Results**; `analysis_result.json` stores the saved analysis snapshot.

---

### 🎯 Key Insight of the Architecture

<p align="justify">

ThreatCraft 2.0 is a <b>two-stage constrained generation framework</b> rather than an unconstrained LLM-only system:
</p>

- Rule-based reasoning enumerates candidate paths under the selected DFD, attack mode and dependency rules.
- Optional LLM review and generation add system- and function-level explanations to those results.
- Domain libraries and implementation details supply contextual evidence; their coverage and the model inputs limit the conclusions.

![-----------------------------------------------------](https://raw.githubusercontent.com/andreasbm/readme/master/assets/lines/solar.png)

<!-- OVERVIEW -->
<h2 id="project-files-description"> :file_folder: Project Files Description</h2>

```bash
ThreatCraft2.0-main/
├── asset/
│   ├── WorkFlow-1.png                  # Supplied automotive workflow figure
│   └── The-Unified-Kill-Chain.pdf       # UKC reference
├── code/
│   ├── frontend/
│   │   ├── automotive/
│   │   │   ├── tool_attack_paths_automotive.py
│   │   │   ├── tool_threat_mapper_automotive.py
│   │   │   └── hierarchy_data_automotive.json
│   │   ├── ics/
│   │   │   ├── tool_attack_paths_ics.py
│   │   │   ├── tool_threat_mapper_ics.py
│   │   │   └── hierarchy_data_ics.json
│   │   └── enterprise/
│   │       ├── tool_attack_paths_enterprise.py
│   │       ├── tool_threat_mapper_enterprise.py
│   │       └── hierarchy_data_enterprise.json
│   └── backend/
│       ├── parse_attack_graph_automotive.py
│       ├── parse_attack_graph_ics.py
│       ├── parse_attack_graph_enterprise.py
│       ├── report_overview.py          # Report overview support
│       ├── report_risk.py              # Risk reporting support
│       └── threat_library/
│           ├── README.md              # Dependency rule format
│           ├── validate_dfd.py        # DFD dependency review
│           ├── impact_feasability_map.json
│           ├── automotive/
│           ├── ics/
│           └── enterprise/
│               # Each domain contains these five JSON libraries,
│               # with its own domain suffix (shown for enterprise):
│               ├── asset_to_threats_enterprise.json
│               ├── attack_vector_feasibility_enterprise.json
│               ├── dependency_enterprise.json
│               ├── impact_map_enterprise.json
│               └── threat_to_tactic_enterprise.json
├── example/
│   ├── Automotive.tm7                    # automotive TM7 examples
│   ├── ICS.tm7                           # ICS TM7 examples
│   ├── Enterprise.tm7                    # enterprise TM7 examples
│   └── SMD/
│       ├── Automotive_SMD.uml
│       └── Automotive_Use_Case.txt
├── web/
│   ├── server.py                      # HTTP server and analysis orchestration
│   ├── index.html                     # Browser interface
│   ├── app.js                         # Analysis workflow and result rendering
│   ├── style.css
│   ├── dfd_builder.py                 # DFD builder endpoints and TM7 export
│   ├── dfd_builder.js
│   ├── dfd_builder.css
│   └── smd_to_dfd/
│       ├── app.py                     # Four-stage DFD generation
│       ├── compiler.py                # Graph compilation and review
│       ├── openai_client.py            # OpenAI request handling
│       ├── prompts.txt
│       └── source.py                  # State machine and use case input handling
├── web_output/                        # Saved analysis runs
│   └── ...
│           
├── run_web.py                         # Main entry point
├── Dockerfile
├── compose.yaml
├── requirements-docker.txt
├── LICENSE.text
└── README.md
```

![-----------------------------------------------------](https://raw.githubusercontent.com/andreasbm/readme/master/assets/lines/solar.png)

<!-- OVERVIEW -->
<h2 id="installation"> :gear: Installation</h2>

<p align="justify">
  Follow the steps below to set up and run <b>ThreatCraft 2.0</b> in your local environment. The commands below are run from the extracted project root unless stated otherwise.
</p>

<ol>
  <li>
    <b>Install Graphviz</b><br/>
    Download and install Graphviz from the official site:<br/>
    https://graphviz.org/download/<br/><br/>
    After installation, make sure to add Graphviz to your system <b>PATH</b> (required for rendering attack graphs).
  </li>

  <li>
    <b>Install Python dependencies</b><br/>
    Run the following command in your project environment:
    <pre><code>python -m pip install -r requirements-docker.txt</code></pre>
    This includes Graphviz Python bindings, Pillow, OpenAI and Google GenAI clients, and WeasyPrint for PDF export. The original README lists <code>pip install graphviz pillow</code> for core operation. API clients are needed for their respective providers; PDF conversion also depends on available system libraries.
  </li>

  <li>
    <b>Verify backend prerequisites</b><br/>
    The supplied README specifies Python <b>3.10+</b>; the Dockerfile uses Python 3.12. Verify that Python and Graphviz are accessible from the terminal:
    <pre><code>python --version
dot -V</code></pre>
  </li>

  <li>
    <b>Run ThreatCraft 2.0</b><br/>
    From the project root, execute:
    <pre><code>python run_web.py</code></pre>
    The server defaults to <code>http://127.0.0.1:8765/</code> and attempts to open the browser automatically. Use <code>python run_web.py --no-browser</code> to suppress automatic browser launch. Press Ctrl+C to stop the server.
  </li>
</ol>

<p align="justify">
  However, if <b>ThreatCraft 2.0</b> cannot be executed properly due to software dependency or local environment configuration issues, it can also be executed using <b>Docker</b>.
</p>

<ol start="5">
  <li>
    <b>Install WSL2 on Windows</b><br/>
    If Docker Desktop is configured to use the WSL2 backend on Windows, enable WSL2 first if needed. Open <b>Windows PowerShell as Administrator</b> and run:
    <pre><code>wsl --install</code></pre>
    After the WSL2 installation is complete, restart the system if required.
  </li>

  <li>
    <b>Install Docker Desktop</b><br/>
    Download and install Docker Desktop for Windows from the official Docker website:<br/>
    https://docs.docker.com/desktop/setup/install/windows-install/<br/><br/>
    After installation, launch <b>Docker Desktop</b> and keep it running.
  </li>

  <li>
    <b>Move to the ThreatCraft 2.0 artifact directory</b><br/>
    Open Windows PowerShell and move to the root directory of the extracted ThreatCraft 2.0 artifact (the directory containing <code>compose.yaml</code>).
  </li>

  <li>
    <b>Build the Docker environment</b><br/>
    Run the following command:
    <pre><code>docker compose build</code></pre>
  </li>

  <li>
    <b>Run ThreatCraft 2.0 in the Docker environment</b><br/>
    Run the following command:
    <pre><code>docker compose up -d</code></pre>
    To use the optional bundled Ollama service, start with <code>docker compose --profile ollama up -d</code> and obtain a model, for example <code>docker compose exec ollama ollama pull llama3.1:8b</code>. Choose the installed model in the UI; the compose configuration defaults to <code>llama3.1:8b</code>.
  </li>

  <li>
    <b>Access ThreatCraft 2.0 through a web browser</b><br/>
    After the container starts successfully, open the following URL in a web browser:
    <pre><code>http://127.0.0.1:8765/</code></pre>
  </li>
</ol>


<p align="justify">
  Once the server starts and the browser can connect, the web interface displays the domain selection screen. Docker persists run outputs through the <code>./web_output:/app/web_output</code> volume. The default host binding is local; avoid exposing the server to untrusted networks.
</p>

![-----------------------------------------------------](https://raw.githubusercontent.com/andreasbm/readme/master/assets/lines/solar.png)

<!-- OVERVIEW -->
<h2 id="usage-example"> :rocket: Usage Example</h2>

### 🎯 Scenario Definition: Remote Attack on Vehicle Door System

This example uses the supplied automotive model [`Automotive.tm7`](example/Automotive.tm7) to examine candidate remote attack paths targeting the vehicle door. The archived report for this scenario is used for the result illustrations below.

- **Target Asset**: `Door`
- **Trust Boundary**: `External Vehicle Boundary`
- **Attack Mode**: `Remote`

---
### **0. Select The Target Domain To Be Analysed**

On the domain selection screen, choose **Automotive / Vehicle** and click **Start**. The other available domains are **ICS / OT** and **Enterprise IT**.

<!-- Media unavailable: domain selection screenshot. Capture from the running ThreatCraft 2.0 web application; do not substitute a synthetic image. -->

<img src="asset/ThreatCraft2.0_Asset/20261211_132853.png" alt="DFD" width="100%">


---

### **1. Launch ThreatCraft & Configure Analysis Context**

After opening `http://127.0.0.1:8765/` and selecting the domain, the **Configure analysis** page is displayed.

Configure the analysis environment as follows:

- 📂 **DFD File Selection**  
  Load `example/Automotive.tm7` using **Browse**. The DFD preview displays the parsed model. 
  
  <img src="asset/ThreatCraft2.0_Asset/20261213_145444.png" alt="DFD" width="100%">
  

  <BR>Alternatively, choose **Generate DFD**, upload the state machine and use case (examples under `example/SMD/`), supply an OpenAI API key, review the DFD and candidate boundaries, and click **Use in ThreatCraft**.

  <img src="asset/ThreatCraft2.0_Asset/asdhf934034.png" alt="DFD" width="100%">




- 🧠 **LLM Configuration**  
  - Select GPT or Gemini, enter a provider-supported model identifier and a valid API key for AI analysis. Use **Test** to check the connection.
  - Alternatively select Ollama with a running Ollama endpoint and an installed model. The local default endpoint is `http://localhost:11434/v1/`; Docker sets its own internal endpoint.
  - To run only rule-based analysis, select GPT or Gemini and leave the API key empty.

- 🎯 **Target Definition**
  - Set **Target Asset**: `Door`

- 🌐 **Trust Boundary Selection**
  - Set **Trust Boundary**: `External Vehicle Boundary`

- ⚔️ **Attack Mode**
  - Select `remote`; the default **Max Depth** is 30 and **Max Paths** is 500.

- ▶️ Click **`Run Analysis`**

  <img src="asset/ThreatCraft2.0_Asset/20261211_133745.png" alt="DFD" width="100%">



> 📌 Note: Domain-specific libraries are used by default and can be replaced through *Library File Settings*. The default output folder is `web_output/`.

<!-- Media unavailable: Configure analysis screenshot. Capture from the running ThreatCraft 2.0 web application; do not substitute a synthetic image. -->

---

### **2. Configure Implementation Detail of Assets**

Next, the **Asset implementation details** page lists the identified assets and data flows. Select implementation categories, types, kinds and properties where known, using the domain's hierarchy data. These selections determine additional CWE/CVE associations and provide context for the optional AI analysis. Click **OK · Analyze** to finalize the analysis.

  <img src="asset/ThreatCraft2.0_Asset/20261213_151036.png" alt="DFD" width="100%">

  <img src="asset/ThreatCraft2.0_Asset/20261213_151045.png" alt="DFD" width="100%">



> 📌 Note: Implementation details are optional. Leaving every selection empty is sufficient for the offline rule-based smoke check; it does not establish implementation-specific vulnerabilities.

<!-- Media unavailable: Asset implementation details screenshot. Capture from the running ThreatCraft 2.0 web application; do not substitute a synthetic image. -->

---

### **3. Check the Analysis Result**

The **Analysis results** page provides five tabs: **Asset Mapping**, **Attack Paths**, **System-Level Review**, **Functional-Level Scenarios**, and **Final Report**. The following subsections retain the template’s grouping; the AI views are separate tabs in 2.0.

---

#### **1) Asset Mapping**

Inspect the identified assets and data flows, applicable threat identifiers and mapped implementation categories, CWE and CVE entries. Select an item for details. Additional CWE/CVE associations depend on implementation selections and library mappings; CVE references are candidates, not verified vulnerabilities.


  <img src="asset/ThreatCraft2.0_Asset/20261213_151352.png" alt="DFD" width="100%">
    <img src="asset/ThreatCraft2.0_Asset/20261213_151425.png" alt="DFD" width="100%">
    <img src="asset/ThreatCraft2.0_Asset/20261213_151439.png" alt="DFD" width="100%">

<!-- Media unavailable: Asset Mapping tab screenshot. Capture from the running ThreatCraft 2.0 web application; do not substitute a synthetic image. -->

---

#### **2) Attack Paths**

Inspect the merged attack graph and enumerated paths. Each path contains ordered assets and threats organized by UKC phases. Select a path for its phase, asset name, threat ID, tactic and threat name. The supplied automotive saved result contains 56 enumerated paths; the offline smoke check independently produced the same count with empty implementation selections.

<img src="asset/ThreatCraft2.0_Asset/20261213_151636.png" alt="Actual merged attack graph from the supplied automotive saved result" width="100%">

<img src="asset/ThreatCraft2.0_Asset/20261213_151653.png" alt="Actual merged attack graph from the supplied automotive saved result" width="100%">


---

#### **3) AI Analysis**
Optional AI analysis is divided into two levels, displayed in the System-Level Review and Functional-Level Scenarios tabs. 

---

##### **Vehicle-Level Review**

For Automotive, the system-level reviewer summarizes the candidate paths, their progression, confidence and recommendations. The supplied automotive snapshot includes a vehicle-level review; the ICS and Enterprise domains use their corresponding system-level review. Review narratives and model-based risks should be assessed against the actual system architecture and evidence.

<img src="asset/ThreatCraft2.0_Asset/20261213_153032.png" alt="Vehicle-level review excerpt from the supplied automotive report, page 4" width="100%">

<img src="asset/ThreatCraft2.0_Asset/20261213_153056.png" alt="Vehicle-level review excerpt from the supplied automotive report, page 4" width="100%">



---

##### **Functional-Level Review**

The functional-level generator uses the mapped asset details and system-level review to describe affected functions, candidate threat scenarios, feasibility and impact/risk assessments, and security requirements. In the supplied automotive saved result, ten functional scenarios are recorded. These are previously generated analytical results, not independently confirmed vulnerabilities.

<img src="asset/ThreatCraft2.0_Asset/20261213_153237.png" alt="Functional-level scenario excerpt from the supplied automotive report, page 35" width="100%">

<img src="asset/ThreatCraft2.0_Asset/20261213_153410.png" alt="Functional-level scenario excerpt from the supplied automotive report, page 35" width="100%">


> 📌 Note: Export JSON and CSV from the results interface and open the **Final Report** tab for the HTML report; PDF is available when generated. To inspect the archived automotive result without a new LLM call, use **Load Results** after starting the web interface.




<img src="asset/ThreatCraft2.0_Asset/20261213_153552.png" alt="Supplied automotive TARA report, page 1" width="100%">
  
![-----------------------------------------------------](https://raw.githubusercontent.com/andreasbm/readme/master/assets/lines/solar.png)


## ⚖️ License

This project is licensed under the [MIT License](LICENSE.text). The supplied license identifies Security Automation aNd Engineering Lab, Korea University, as the 2026 copyright holder.

---

## ✉️ Contact

- **Corresponding Author** — Individual contact details not confirmed in the supplied 2.0 archive.
- **First Author** — Individual contact details not confirmed in the supplied 2.0 archive.
- **Second Author** — Individual contact details not confirmed in the supplied 2.0 archive.
- **Third Author** — Individual contact details not confirmed in the supplied 2.0 archive.
- **Our Lab** — [Security Automation aNd Engineering Lab (SANE Lab)](https://sites.google.com/view/seceng/home); the web application also links to [GitHub · heeyapro](https://github.com/heeyapro).
---
