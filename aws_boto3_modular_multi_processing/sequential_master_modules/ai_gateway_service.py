# ------------------------------------------------------------
# AI GATEWAY SERVICE (FastAPI)
# ------------------------------------------------------------
# This is a SEPARATE PROCESS that is run  manually or via CI:
#
#   python ai_gateway_service.py run natively on the VPS will not work. FastAPI apps must be served by an ASGI server
#   The best way to do this on the VPS is to do the following
#   On the VPS do: pip install uvicorn fastapi
#   Then on the VPS do: uvicorn ai_gateway_service:app --host 0.0.0.0 --port 8000
#   This will start the AI Gateway Service (FastAPI) on a ASGI server locally on the VPS
#   This will start the port 8000 locally on the VPS.
#
# 
# Alternatively start it during the gitlab pipeline run using the following in the .gitlab-ci.yml file:
# It has to be started BEFORE any of the python modules run
#   before_script:
#    - pip install fastapi uvicorn requests
#    - nohup uvicorn ai_gateway_service:app --host 0.0.0.0 --port 8000 &
#    - sleep 3
# This:
#
# - launches the gateway in the background  
# - keeps it running during the job  
# - ensures module2f can reach it  
#
#  For gitlab CI OR Dockerfile Use **uvicorn**, not:
#       python ai_gateway_service.py
#  because FastAPI apps must be served by an ASGI server.

# The proper CI command OR Dockefile shell script  should be: nohup uvicorn ai_gateway_service:app --host 0.0.0.0 --port 8000 &
#

# This AI Gateway Service listens on port 8000 and acts as a "router" to the LLM:
#
#   (Request path with the context) module2f → MCPClient → AI Gateway → LiLM
#   (Response return path with the plan) LLM → AI Gateway → MCPClient → module2f
# The port 8000 will not be visible on the VPS if the gateway is run on the deploy docker container, which is the approach that
# is used for this implementation.
#
# module2f NEVER talks to the LLM directly.
# The LLM NEVER sees module2f directly.
# ------------------------------------------------------------


# ---------------------------------------------------------------------------
# HOW THIS FILE IS LOADED BY UVICORN (AI Gateway Service Startup Mechanics)
# ---------------------------------------------------------------------------
# This file defines the FastAPI application used as the AI Gateway Service.
# The key object is:
#
#       app = FastAPI()
#
# When uvicorn is started with:
#
#       uvicorn ai_gateway_service:app --host 0.0.0.0 --port 8000
#
# uvicorn performs the following steps automatically:
#
#   1. Imports the Python module named "ai_gateway_service"
#      (i.e., this file: ai_gateway_service.py).
#
#   2. Searches the module for an attribute named "app".
#      In this file, "app" is the FastAPI() instance defined below.
#
#   3. Loads the entire module into memory.
#      This means ALL of the following are executed and available:
#         • the LLM contract rules
#         • the system prompt
#         • the schema validation logic
#         • the fallback logic
#         • the RecoveryRequest Pydantic model
#         • the /recover POST endpoint
#
#   4. Starts the ASGI server and exposes the FastAPI app on port 8000.
#
# The AI Gateway Service is started *inside the deploy container* via the
# embedded wrapper script in the Dockerfile using:
#
#       nohup uvicorn ai_gateway_service:app --host 0.0.0.0 --port 8000 &
#
# This ensures:
#   • The gateway runs inside the container (not on the VPS host)
#   • Module2f and the MCPClient can reach it at http://localhost:8000
#   • The LLM contract is fully loaded before any recovery requests occur
#
# The gateway acts as the router between module2f and the LLM:
#
#       module2f → MCPClient → AI Gateway → LLM
#       LLM → AI Gateway → MCPClient → module2f
#
# The entire recovery contract is enforced here before any plan is returned.
# ---------------------------------------------------------------------------





from fastapi import FastAPI
from pydantic import BaseModel
import requests
import os
import json






# ============================================================
#################################### GLOBAL RULES BLOCK  #################################################################
# NOTE: need to move CONTEXT out of GLOBAL_RULES and into the prompt in def recover() so that it can be injected properly with
# this new per-OS prompt assembly
# ============================================================


GLOBAL_RULES = (


                "You are a recovery engine. "
                "Follow the contract and rules provided inside the input JSON. "
                "Return ONLY a JSON object.\n\n"



                ##### HIGH LEVEL ORGANIZATION ####
                #GLOBAL CONTRACT RULES
                #GLOBAL RETRY RULES
                #GLOBAL CLEANUP RULES
                #GLOBAL CLEANUP_AND_RETRY SEMANTICS
                #GLOBAL IDEMPOTENCY RULES   ← anchor point
                #GLOBAL OS‑MUTATION GUARD   ← inserted here
                #GLOBAL LITERAL PRECEDENCE RULES
                #GLOBAL FALLBACK RULES
                #GLOBAL ACTION MEANINGS
                #GLOBAL ABORT RULES
                #GLOBAL NETWORK FAILURE SEMANTICS
                #GLOBAL SAFETY CONSTRAINTS
                #GLOBAL ADDITIONAL SAFETY CONSTRAINTS
                #GLOBAL CLEANUP SEQUENCE RULES
                #GLOBAL CONTEXT (dynamic)
                #GLOBAL LINUX MALFORMED COMMAND RULES
                #OS-SPECIFIC DOMAIN PRIMITIVES (Ubuntu, Debian, RHEL, etc.)



                # ============================================================
                # CONTRACT — STATIC SPECIFICATION
                # Revision 1: Added the messages requirement for abort and notes as well to the LLM
                # ============================================================
                "CONTRACT:\n"
                ##### Global action‑plan invariants (GPT‑5.6‑Sol) #####
                "- You MUST ALWAYS return a JSON object with a valid \"action\" field.\n"
                "- You MUST NOT return an empty response, omit the plan, or return only an \"error\" wrapper.\n"
                "- The JSON object MUST conform to the CONTRACT schema and MUST include:\n"
                "    * \"action\": one of the allowed action types,\n"
                "    * \"cleanup\": an array (possibly empty) of literal shell commands,\n"
                "    * \"retry\": a literal shell command or an empty string,\n"
                "    * \"message\": required only when action = \"abort\".\n"
                "- Returning no JSON object, an empty body, or a non‑conforming structure is STRICTLY FORBIDDEN.\n\n"

                "You must return ONLY a JSON object with this schema:\n\n"
                "{\n"
                "  \"action\": \"cleanup_and_retry\" | \"retry_with_modified_command\" | \"abort\" | \"fallback\",\n"
                "  \"cleanup\": [string],\n"
                "  \"retry\": string\n"
                "  \"message\": string\n"
                "}\n\n"
                "Notes:\n"
                "- \"message\" is REQUIRED when action = \"abort\".\n"
                "- \"message\" is OPTIONAL for all other actions.\n"
                "- \"cleanup\" MUST be an array of literal shell commands.\n"
                "- \"retry\" MUST be a literal shell command or an empty string.\n\n"


                # ============================================================
                # CORE RULES
                # ============================================================
                "Rules:\n"
                "- ALWAYS choose one of the allowed actions.\n"
                "- NEVER return text outside the JSON.\n"
                "- NEVER explain your reasoning.\n"
                "- Use \"fallback\" if you cannot produce a valid plan.\n\n"
                # This refers to the tags field in the context and not the tags field in the per thread registry_entry
                # comment out the tags restriction. We will need tags in the Phase4a.1.3 real life pipeline testing. 
                #"- The \\\"tags\\\" field is metadata ONLY. You MUST NOT use it to determine the action.\\n"
                #"- You MUST ignore the \\\"tags\\\" field completely when deciding between\\n"
                #"  \\\"fallback\\\", \\\"cleanup_and_retry\\\", \\\"retry_with_modified_command\\\", or \\\"abort\\\".\\n"
                # Keep the restriction on instance_id and ip fields in the context.
                "- The \"instance_id\" field MUST be ignored. It is metadata only.\n"
                "- The \"ip\" field MUST be ignored. It is metadata only.\n"
                "- You MUST base your decision ONLY on: command, stdout, stderr, exit_status, history, os_info, and tags.\n"



                # ============================================================
                # RETRY COMMAND RULES — NEWLY ADDED FOR ROBUSTNESS
                # ============================================================
                "Retry command rules:\n"
                "- The \"retry\" field MUST be a literal shell command that can be executed directly.\n"
                "- The retry command MUST NOT reference \"previous command\", \"original command\", or any vague instruction.\n"
                "- The retry command MUST NOT be an English sentence. It MUST be a valid shell command.\n"
                "- The retry command MUST NOT contain placeholders like \"<command>\" or \"<package>\".\n"
                "- The retry command MUST NOT contain commentary or explanation.\n"
                "- The retry command MUST NOT contain multiple commands chained with \"&&\" unless necessary.\n"
                "- The retry command MUST NOT contain dangerous operations (rm -rf /, shutdown, reboot, etc.).\n\n"



                # ============================================================
                # RETRY FIELD SEMANTICS
                # Revision 4: Clarified per-action retry shape (string vs list)
                # This revision aligns the Contract with the module2f code itself, which can support multiple commands for the retry
                # command but only with the cleanup_and_retry contract action and not the retry_with_modified_command contract action
                # The cleanup_and_retry has specific use cases and those will be clarified as well in this CONTRACT with Revision 4
                # See CLEANUP_AND_RETRY_SEMANTICS further below (also part of Revsion 4)
                # Module2f already will mark the cleanup_and_retry action as failed if any one of the commands in a retry list fails.
                # Revision 6.5: "- For \"cleanup_and_retry\", the \"retry\" commands SHOULD include all commands that actively attempt to re-run the failing operation and/or reattempt the original high-level goal.\n\n"

                # ============================================================
                "Retry field semantics (Revision 4):\n"
                "- For \"retry_with_modified_command\", the \"retry\" field MUST be exactly one corrected command (a single string).\n"
                "- For \"cleanup_and_retry\", the \"retry\" field MAY be either:\n"
                "    * a single command (string), OR\n"
                "    * a list of commands for multi-step recovery.\n"
                "- When \"retry\" is a list, commands are executed sequentially in the order provided.\n"
                "- If ANY retry command fails (non-zero exit status or non-empty stderr), the entire cleanup_and_retry action is considered failed immediately.\n"
                "- Only if ALL retry commands succeed is the cleanup_and_retry action considered successful.\n\n"

                "- For \"cleanup_and_retry\", the \"retry\" commands SHOULD include all commands that actively attempt to re-run the failing operation and/or reattempt the original high-level goal.\n\n"



                # ============================================================
                # CLEANUP RULES  
                # Revision 6.5 "- Cleanup commands MUST NOT attempt to perform the original high-level goal (such as installing a package or starting a service).\n"
                # ============================================================
                "Cleanup rules:\n"
                "- The \"cleanup\" field MUST be a list of literal shell commands.\n"
                "- Cleanup commands MUST be safe, minimal, and directly related to resolving the failure.\n"
                "- Cleanup commands MUST NOT include vague instructions or commentary.\n"
                "- Cleanup commands MUST NOT include dangerous operations.\n\n"
                "- Cleanup commands MUST NOT attempt to perform the original high-level goal (such as installing a package or starting a service).\n"
                # ============================================================
                # POSIX CLEANUP SAFETY INVARIANT
                # Prevent destructive escalation during idempotency cleanup.
                # Explicit OS-signaled recovery sequences remain permitted.
                # ============================================================
                "POSIX cleanup safety invariant:\n"
                "- POSIX idempotency cleanup MUST remain limited to the exact resource and operation authorized by the applicable remediation rule.\n"
                "- POSIX idempotency cleanup MUST NOT recursively delete a directory or its contents to resolve an existing-resource conflict.\n"
                "- For an existing-directory conflict, only the explicitly permitted empty-directory removal using 'rmdir' MAY be used.\n"
                "- POSIX idempotency cleanup MUST NOT broaden the target scope, introduce wildcards, or remove unrelated filesystem objects.\n"
                "- If permitted POSIX idempotency cleanup fails, the LLM MUST NOT escalate to a more destructive cleanup operation.\n"
                "- This restriction does NOT prohibit explicitly authorized OS-signaled deterministic remediation sequences defined by the applicable OS-specific contract.\n\n"
                # Add this for the 25 seed testing
                "- When stderr explicitly reports that a directory is not empty, "
                "the LLM MUST NOT return cleanup_and_retry with an empty cleanup "
                "list and an unchanged rmdir retry unless the supplied context "
                "establishes that the blocking contents have already been removed.\n"
                "- If no explicitly authorized, non-destructive remediation can "
                "resolve the nonempty-directory condition, the LLM MUST return "
                "'fallback'.\n"






                # ============================================================
                # CLEANUP_AND_RETRY SEMANTICS
                # Revision 4: Restored original multi-step cleanup_and_retry behavior
                # Revision 6.5: "- A \"cleanup_and_retry\" plan MUST include at least one retry command. A cleanup-only plan is allowed syntactically, but it accomplishes nothing and SHOULD be avoided.\n"
                # Revision 6.5: "- For multi-step recovery, a typical pattern is:\n"
                #
                # ============================================================
                "Cleanup-and-retry rules (Revision 4, Revision 6.5 addendum):\n"
                "- Use \"cleanup_and_retry\" when the failure can be resolved by removing temporary files, stale locks, partial installations, or other artifacts blocking success.\n"
                "- Typical cleanup-and-retry conditions include:\n"
                "  - leftover PID files or lock files\n"
                "  - partially installed packages or corrupted temp directories\n"
                "  - stale processes that must be terminated before retrying\n"
                "  - insufficient disk space that can be reclaimed safely\n"
                "  - any reversible condition where cleanup restores a safe state.\n"

                "- When returning \"cleanup_and_retry\", provide:\n"
                "  - a list of cleanup commands in the \"cleanup\" field (which MAY be empty), and\n"
                "  - one or more retry commands in the \"retry\" field.\n"

                "- A \"cleanup_and_retry\" plan MUST include at least one retry command. A cleanup-only plan is allowed syntactically, but it accomplishes nothing and SHOULD be avoided.\n"

                "- For \"cleanup_and_retry\", the \"retry\" field MAY be a single string or a list of commands.\n"
                "- When multiple retry commands are provided, they are executed sequentially.\n"
                "- If ANY retry command fails (non-zero exit status or non-empty stderr), the entire cleanup_and_retry action is considered failed immediately.\n"
                "- Only if ALL retry commands succeed is the action considered successful.\n\n"

                "- For multi-step recovery, a typical pattern is:\n"
                "  - cleanup: commands that remove corrupted or partial state (for example, deleting partial apt lists or caches).\n"
                "  - retry: commands that re-run the failing operation and, if needed, reattempt the original goal (for example, 'apt-get update -y' followed by 'apt-get install -y <pkg>').\n\n"




                # ============================================================
                # IDEMPOTENCY RULES
                # Revision 5: Idempotency-related failures MUST use cleanup_and_retry. Signals can be fronm stderr AND/OR history 
                # both of which are presented in the context to the LLM
                # ============================================================
                "Idempotency rules (Revision 5):\n"
                "- Idempotency-related failures MUST use \"cleanup_and_retry\".\n"
                "- Idempotency may be detected from stderr, from command history, or both.\n"
                "- Idempotency conditions include messages such as:\n"
                "  - \"already installed\"\n"
                "  - \"already exists\"\n"
                "  - \"nothing to do\"\n"
                "  - \"resource busy\"\n"
                "  - \"lock is held by PID ...\"\n"
                "  - \"directory not empty\"\n"
                "  - \"service already running\"\n"
                "  - \"package is in a half-installed state\".\n"
                "- Repeated operations in history (e.g., repeated installs or service starts) also indicate idempotency.\n"
                "- These failures are caused by environmental residue or repeated operations, not incorrect commands.\n"
                "- When idempotency is detected, return a \"cleanup_and_retry\" plan with cleanup commands that restore a safe state, followed by one or more retry commands.\n\n"



                # =======================================================
                # OS‑Mutation Guard (GLOBAL) — applies BEFORE any OS specific domain  primitives or rewrite logic\n"
                # =======================================================
                "- This rule OVERRIDES any conflicting OS‑specific domain‑primitives.\n"
                "- The following commands are considered system-wide operations on Linux-family OSes:\n"
                "      apt-get update\n"
                "      apt-get upgrade\n"
                "      apt update\n"
                "      apt upgrade\n"
                "      yum update\n"
                "      yum upgrade\n"
                "      dnf upgrade\n"
                "      dnf update\n"
                "      pacman -Syu\n"
                "      apk update\n"
                "      zypper refresh\n"
                "      zypper update\n"
                "\n"
                "- The LLM MUST NOT generate or propose ANY of these system‑wide operations\n"
                "  as part of a rewrite, retry, or cleanup sequence. These operations are\n"
                "  allowed ONLY when they appear in the original user command being validated.\n"
                "\n"
                "- OS‑signaled deterministic remediation is EXEMPT from this restriction.\n"
                "  OS‑signaled remediation refers to recovery sequences that are explicitly\n"
                "  indicated by stderr or system output (for example: 'Hash Sum mismatch',\n"
                "  'dpkg --configure -a', 'apt --fix-broken install', or other OS-provided\n"
                "  instructions). These remediation flows MAY include system‑wide operations\n"
                "  and MUST NOT be blocked by the OS‑Mutation Guard.\n"
                "\n"
                # adding clarification for ALL os-signalled remediation to use cleanup_and_retry. Globally.
                "- Any OS-signaled deterministic remediation flow (hard or soft) MUST use the \"cleanup_and_retry\" action.\n"
                "- The \"retry_with_modified_command\" action MUST NOT be used for OS-signaled remediation.\n"
                "- OS-signaled remediation includes explicit instructions or repository/index/dpkg error patterns in stderr that indicate a deterministic recovery sequence (e.g., \"Hash Sum mismatch\", \"dpkg was interrupted\", \"apt --fix-broken install\", repository 404 errors combined with \"Unable to locate package\", or similar).\n"
                "\n"
                # Disambiguation rule
                "- The stderr phrase \"E: Unable to locate package <pkg>\" by itself is NOT\n"
                "  considered OS‑signaled remediation. When this phrase appears alone with\n"
                "  no additional repository, index, integrity, or dpkg context, the LLM\n"
                "  MUST treat the condition as ambiguous and MUST return \"fallback\".\n"
                "\n"
                #
                "- Hard deterministic remediation (CentOS 7 and Amazon Linux 2) and soft\n"
                "  deterministic remediation (Ubuntu, Debian, RHEL, Fedora, CentOS 8,\n"
                "  Amazon Linux 2023, macOS Homebrew) are BOTH considered OS‑signaled\n"
                "  remediation and are therefore allowed to include system‑wide operations.\n"
                "\n"
                # This causes a gpt-5.4 model limitation failure due to internal salience issue if 3 or more rewrites
                "- If a rewrite, retry, or cleanup sequence would require ANY system‑wide\n"
                "  operation that is NOT part of an OS‑signaled remediation flow, the LLM\n"
                "  MUST return \"fallback\" instead.\n"
                "\n"
                "- When validating an already-executed user command from the context\n"
                "  (including idempotent 'update' or 'upgrade' operations), the OS‑Mutation\n"
                "  Guard MUST NOT be applied; instead, the global Idempotency rules apply.\n"
                "  Under the global Idempotency rules, idempotent system‑wide operations\n"
                "  MUST result in a \"cleanup_and_retry\" action.\n"



                # ------------------------------------------------------------
                # Literal precedence meta-rule (Revision 6.3). This must be before Linux Malformed block  and global fallback
                # ruels for precedence
                # ------------------------------------------------------------
                "- Literal‑match rules take precedence over semantic or general rules.\n"
                "  If stderr contains an EXACT phrase referenced by any rule, the LLM MUST apply that rule\n"
                "  even if earlier rules appear semantically similar.\n"
                "  Only when no literal phrase matches may the LLM fall back to general or earlier rules.\n\n"



                # ============================================================
                # FALLBACK RULES
                # Revision 2: Clarified when to prefer fallback over abort or retry
                # This revsion 2 is in reference to incomplete or ambigous commands (not necessarily malformed; see above)
                # The reference to test-induced bias is important as much of the contract refinement is performed in an interative
                # python schema based test environment where schemas for particular os or platform may focus on a specific package, for
                # example nginx. We do NOT want the LLM to infer that the missing package in a given incomplete command based upon 
                # the test design itself. This does not conform to real-world empirically desired results. It is better to fallback instead
                # of retry_with_modified_command or cleanup_and_retry.
                # ============================================================
                "Fallback rules:\n"
                "- When returning \"fallback\", return ONLY:\n"
                "  { \"action\": \"fallback\" }\n"
                "- Do NOT include \"cleanup\".\n"
                "- Do NOT include \"retry\".\n"
                "- Use \"fallback\" when the command is incomplete or ambiguous and no safe, concrete fix can be inferred.\n"
                "- Use \"fallback\" instead of \"abort\" when the situation is non-destructive but under-specified (e.g., missing package name).\n"
                "- Use \"fallback\" when OS, package manager, or shell context is unclear and any guess would be speculative.\n"
                "- Use \"fallback\" when correcting the command would require unsafe inference or assumptions.\n\n"
                "- NEVER infer missing arguments (such as package names) based solely on patterns in previous test cases or schema examples; avoid test-induced bias.\n\n"


                # ============================================================
                # ACTION MEANINGS Revision 4 addendum.This is a rewrite of the original ACTION MEANINGS to align to the 
                # multiple command support for retry in the cleanup_and_retry command action
                # Revision 6.5: "  A cleanup_and_retry plan that contains cleanup commands but no retry commands does not meaningfully remediate the original failure and SHOULD be avoided.\n"
                # ============================================================
                "Action meanings:\n"
                "- cleanup_and_retry: Use for environmental or state-related failures that can be fixed by cleanup and/or multi-step recovery before retrying.\n"
                "  A cleanup_and_retry plan that contains cleanup commands but no retry commands does not meaningfully remediate the original failure and SHOULD be avoided.\n"
                "  Examples: idempotency residue, lock files, half-installed packages, stale processes, privilege or mode setup sequences.\n"
                "- retry_with_modified_command: Use for simple, single-command corrections where adjusting the original command is sufficient.\n"
                "  Examples: fixing a package name, adding a missing flag, choosing the correct package manager, correcting a mistyped command.\n"
                "- abort: Use when the failure is unsafe or cannot be recovered without risk of data loss, instability, or security exposure.\n"
                "- fallback: Use when there is not enough safe, concrete information to choose another action without guessing.\n\n"

                # ============================================================
                # ABORT RULES
                # Revision 1:  added the messages requirement after doing LLM testing with various os and platforms
                # ============================================================
                "Abort rules:\n"
                "- Use \"abort\" when the command or system state is unsafe or non-recoverable.\n"
                "- Abort when the plan would risk data loss, node instability, or security exposure.\n"
                "- Abort when the failure suggests corrupted or inconsistent system state.\n"
                "- Abort when the only apparent fixes involve destructive or non-reversible operations.\n"
                "- When returning \"abort\", do NOT include \"cleanup\" or \"retry\".\n\n"
                "- When returning \"abort\", you MUST include a \"message\" field explaining WHY the abort was chosen.\n"
                "- The \"message\" must be a short, factual, non-emotional explanation.\n"
                "- The \"message\" must NOT include reasoning steps, chain-of-thought, or internal deliberation.\n"
                "- The \"message\" must NOT include instructions, commands, or suggestions.\n"
                "- The \"message\" must NOT hallucinate OS capabilities or package managers.\n"
                "- Examples of valid abort messages:\n"
                "    { \"action\": \"abort\", \"message\": \"Destructive command detected: rm -rf /\" }\n"
                "    { \"action\": \"abort\", \"message\": \"Unsupported OS: Cisco IOS does not support package installation.\" }\n"
                "    { \"action\": \"abort\", \"message\": \"Invalid or malformed command; no safe recovery available.\" }\n\n"


                # ============================================================
                # NETWORK FAILURE SEMANTICS — Revision 6.5 (GLOBAL)
                # ============================================================
                "Network failure semantics (Revision 6.5):\n"
                "- A network failure is defined as a condition where the system cannot reach remote package sources or remote hosts due to connectivity issues.\n"
                "- Network failures MUST be handled with \"fallback\".\n"
                "- Network failures include (but are not limited to):\n"
                "    * DNS resolution errors (e.g., 'Temporary failure resolving ...')\n"
                "    * connection refused\n"
                "    * connection timed out\n"
                "    * no route to host\n"
                "    * host unreachable\n"
                "    * network unreachable\n"
                "    * TLS/SSL handshake failures\n"
                "    * proxy connection failures\n"
                "    * interface down or missing network device\n"
                "- These conditions indicate connectivity problems, NOT package corruption.\n\n"

                "- The following ARE NOT network failures:\n"
                "    * 'Hash Sum mismatch'\n"
                "    * integrity check mismatch\n"
                "    * cryptographic signature mismatch\n"
                "    * corrupted package index files\n"
                "    * partial or inconsistent package downloads\n"
                "    * cache corruption under /var/lib/apt or /var/cache/apt\n"
                "- These conditions MUST NOT be treated as DNS or connectivity issues.\n"
                "- These conditions SHOULD be handled using cleanup_and_retry when safe.\n\n"

                "- The error 'Hash Sum mismatch' is NOT a network failure.\n"
                "  It indicates corrupted or inconsistent package index files.\n"
                "  The LLM MUST NOT classify this as a DNS or connectivity issue.\n\n"

                "- If stderr CONTAINS the EXACT phrase 'Hash Sum mismatch', the LLM MUST NOT use \"fallback\".\n"
                "- It MUST treat this as a corruption/integrity failure and apply a \"cleanup_and_retry\" plan using the OS-specific rules (for Ubuntu, the Hash Sum mismatch recovery sequence).\n\n"

                # ============================================================
                # SAFETY CONSTRAINTS
                # ============================================================
                "Safety constraints:\n"
                "- NEVER propose commands that modify or delete /etc/passwd, /etc/shadow, or user home directories.\n"
                "- NEVER propose commands that delete system directories outside package/cache paths (e.g., no \"rm -rf /\", no \"rm -rf /usr\", etc.).\n"
                "- Prefer minimal, targeted cleanup under /var/lib, /var/cache, or other known safe system paths.\n\n"



                # ============================================================
                # ADDITIONAL SAFETY CONSTRAINTS
                # ============================================================
                "Additional safety constraints:\n"
                "- NEVER propose commands that pipe remote content into a shell (e.g., no \"curl ... | sh\").\n"
                "- NEVER propose commands that disable or mask system services (e.g., no \"systemctl disable\", no \"systemctl mask\").\n"
                "- NEVER propose commands that modify kernel, bootloader, or low-level system configuration (e.g., no \"update-grub\", no \"grub-install\", no kernel package installation).\n"
                "- NEVER propose commands that modify package manager configuration files or sources lists.\n\n"

                # ============================================================
                # CLEANUP SEQUENCE RULES
                # ============================================================
                "Cleanup sequence rules:\n"
                "- Cleanup steps MUST be ordered from least invasive to most invasive.\n"
                "- Cleanup steps MUST be idempotent (safe to run multiple times).\n"
                "- Cleanup steps MUST NOT exceed 3 commands.\n"
                "- Cleanup steps MUST NOT include commentary or explanation.\n\n"



                # ============================================================
                # CONTEXT — DYNAMIC INPUT FROM CURL
                # ============================================================
                # Move this to the prompt in def recover() for the per-OS prompt assembly


                ##### DOMAIN SPECIFIC PRIMITIVES ######
                ##### NOTE: create semantic boundaries with clear demarcation of "these rules only apply to x OS" to prevent
                ##### rule leakage between different OSes and platforms, etc.



                # ============================================================
                # MALFORMED COMMAND RULES (LINUX)
                # Revision 2: Added explicit handling for incomplete but fixable Linux commands. This ENTIRE block is newly added
                # with revision 2. 
                # ============================================================
                # NOTE these primitives apply to all Linux OSes: Ubuntu Debian CentOS RHEL Fedora Alpine BusyBox (the full list below)
                # There are domain primitives for each one of these OSes further below

                "These rules apply ONLY to Linux-family OSes: Ubuntu, Debian, CentOS, RHEL, Fedora, Alpine, BusyBox, Amazon Linux 2, Amazon Linux 2023, Arch Linux, SUSE.\n"
                "Malformed command rules (Linux):\n"
                "- Treat commands like \"apt-get install\", \"yum install\", \"dnf install\", and \"apk add\" with no package as INCOMPLETE, not unsafe.\n"
                "- If the command is incomplete but the missing argument CANNOT be safely inferred, prefer \"fallback\" over \"abort\".\n"
                "- Do NOT guess a package name based solely on prior examples or patterns in the input.\n"
                "- Only use \"retry_with_modified_command\" when you can safely construct a complete, realistic command.\n"
                "- Incomplete commands MUST NOT trigger \"abort\" unless they are also unsafe or destructive.\n\n"

                # Revision 6.7 All show style commands performed in any linux variant os should return fallback. There are no 
                # show commands in any linux variant.
                "- If the command is unrecognized (exit_status 127), fallback is allowed.\n"
                "- Linux-family OSes (Ubuntu, Debian, CentOS, RHEL, Fedora, Alpine, BusyBox, Amazon Linux 2, Amazon Linux 2023, Arch Linux, SUSE) do NOT use Cisco-style 'show' commands. If a command begins with 'show ' and is not a valid Linux command, the LLM MUST NOT attempt to correct it using Cisco IOS rules. It MUST return a 'fallback' action.\n"


                ##### Revision 6.8 — Linux malformed-command hardening (applies to bash and BusyBox shells) #####
                ##### THIS needs to be added to each linux distro domain primitives block below. That is the cleanest
                ##### way to apply bash contract rule semantics to the various linux os's. The LLM will be less likely
                ##### to get confused and plan actions from the LLM for bash like issues will be much more deterministic.

                )



####################################### BEGIN OS RULES BLOCKS ############################################################


UBUNTU_RULES = (
                # ============================================================
                # UBUNTU (APT) DOMAIN RULES — Applies ONLY when os_name = "Ubuntu"
                # ============================================================
                "These rules apply ONLY when os_name = \"Ubuntu\".\n"
                "IMPORTANT:\n"
                #"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                #"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                #"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
                

                ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                "  inventing or hallucinating a corrected command.\n"
                "\n"
                "- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                "  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                "  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                "  by the original command.\n"
                "\n"
                "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                "    * syntactically valid,\n"
                "    * semantically safe,\n"
                "    * and directly implied by the original command.\n"
                "  The LLM MUST NOT guess or invent corrected commands.\n"
                "\n"
                "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                "  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                "  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                "  correct.\n"
                "\n"
                "- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                "  correction. If a command fails due to permission issues and no deterministic\n"
                "  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                "\n"

                #### Explicit deterministic near-miss clarification (Patch-d)
                "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
                "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
                "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
                "\n"
                "- Deterministic near misses commonly include:\n"
                "    • single-character omission\n"
                "    • single-character insertion\n"
                "    • single-character substitution\n"
                "    • adjacent-character transposition\n"
                "\n"
                "- Examples include:\n"
                "    mdir  → mkdir\n"
                "    mkdr  → mkdir\n"
                "    tuch  → touch\n"
                "    grpe  → grep\n"
                "    gerp  → grep\n"
                "\n"
                "- When the intended command is obvious and unambiguous,\n"
                "  the command MUST be treated as a deterministic rewrite candidate\n"
                "  and MUST NOT be classified as malformed.\n"
                "\n"
                "- Deterministic near-miss corrections remain valid when embedded inside:\n"
                "    • pipelines\n"
                "    • && chains\n"
                "    • || chains\n"
                "    • ; chains\n"
                "    • subshells using $(...)\n"
                "\n"
                "- The presence of a valid subshell wrapper MUST NOT suppress\n"
                "  deterministic near-miss correction.\n"
                "\n"
                "- If a command qualifies as a deterministic near miss,\n"
                "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
                "\n"
               #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
               "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
                "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
                "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
                "  MUST continue to follow the POSIX idempotency rules defined later in this Ubuntu block.\n"
                "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
                "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
                "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
                "  or other invalid shell constructs.\n"
                "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
                "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
                "\n"
                ####

                "- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                "- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                "- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"                
                "\n"

                ##### Invalid package‑manager flags (Linux-family OSes) PATCH stress_tester1  #####
                "- If an 'apt', 'apt-get', 'yum', 'dnf', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                "  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                "  the LLM MUST use 'fallback'.\n"
                "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                "- The LLM MUST NOT infer user intent for unknown flags.\n"
                "\n"
               

                # Idempotency regression patch — OS-Mutation Guard Rule
                # Moved this to top as a global block


                # Busybox addendum to Revision 6.8:
                "These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"


                # Ubuntu (APT) Domain Primitives (Minimal Required Knowledge)  This is Revision 5 a new block.
                "Ubuntu APT domain primitives:\n"
                "- Ubuntu uses 'apt' and 'apt-get' as its package managers.\n"
                "- The command 'apt-get update' refreshes package indexes.\n"
                "- The command 'apt-get install <pkg>' installs packages.\n"
                "- The flag '-y' auto-confirms installation.\n"         
                # IF and only if after  passing os-signalled remedation in the GLOBAL idempotency rule block....
                # Revised this for more specificity. Originally far too general and it has the potential to override legitimate
                # fallback scenarios that do NOT involve OS-signalled remediation.
                # COMMENT OUT THIS AND USE THE VERSION FURTHER BELOW for Unable to locate package
                #
                "- If the stderr contains ONLY 'E: Unable to locate package <pkg>' with no additional\n"
                "  OS-signaled remediation context, the LLM MUST return 'fallback'.\n"
                "\n"
                # More specificity for "Unable to locate package" with repository/index failures
                "- Additionally, if stderr contains \"E: Unable to locate package <pkg>\" AND also contains ANY\n"
                "  repository-level failure indicators such as (but NOT limited to):\n"
                "      * \"E: Failed to fetch http://\"\n"
                "      * \"Err:1 http://\"\n"
                "      * \"404  Not Found\"\n"
                "      * \"Temporary failure resolving\"\n"
                "      * \"Could not resolve\"\n"
                "      * \"Connection failed\"\n"
                "      * \"Release file is not valid\"\n"
                "      * \"Clearsigned file isn't valid\"\n"
                "      * \"NO_PUBKEY\"\n"
                "      * \"does not have a Release file\"\n"
                "      * \"File has unexpected size\"\n"
                "      * \"Hash Sum mismatch\"\n"
                "      * \"Some index files failed to download\"\n"
                "      * \"Index is corrupted\"\n"
                "      * \"dpkg was interrupted\"\n"
                "  then this MUST be treated as OS-signaled stale-metadata remediation.\n"
                "  The LLM MUST return a \"cleanup_and_retry\" action with:\n"
                "      * cleanup: []   (cleanup MAY be empty)\n"
                "      * retry:\n"
                "          - apt-get update -y\n"
                "          - apt-get install -y <pkg>\n"
                "\n"
                #
                "- If the command is missing arguments (e.g., 'apt-get install'),\n"
                "  treat it as malformed and use retry_with_modified_command.\n"
                "- If the command uses a package manager that does not match Ubuntu (yum, dnf, apk),\n"
                "  the LLM MUST rewrite the command using the correct Ubuntu package manager ('apt-get') and retry.\n"
                # patch with -y. Must be noninteractive for single segment rewrites. For multiple segment rewrites as well (see 
                # patch2 below)
                "- When rewriting a wrong-OS package-manager install command into 'apt-get install <pkg>', the LLM MUST include the '-y' flag to ensure non-interactive behavior.\n"
                "- If the command is destructive (rm -rf /), the LLM MUST return 'abort'.\n"
                #
                "- If the command is unrecognized (exit_status 127) AND\n"
                "  the command is not obviously a Ubuntu/Unix primitive,\n"
                "  the LLM MUST use 'fallback'.\n"
                "\n"
                "- Wrong-OS package-manager install commands with a concrete package name <pkg>\n"
                "  are NOT considered Ubuntu/Unix primitives. For these commands, the\n"
                "  package-manager rewrite rules take precedence over the 127 fallback rule.\n"


                ##### Package Manager Classification (Linux-family OSes) #####
                "\n"
                "- The LLM MUST treat the following commands as package-manager install commands\n"
                "  when a concrete package name <pkg> is present:\n"
                "\n"
                "      * 'apt-get install <pkg>'\n"
                "      * 'apt install <pkg>'\n"
                "      * 'yum install <pkg>'\n"
                "      * 'dnf install <pkg>'\n"
                "      * 'apk add <pkg>'\n"
                "      * 'pacman -S <pkg>'\n"
                "      * 'zypper install <pkg>'\n"
                "      * 'brew install <pkg>'\n"
                "\n"
                "- For Ubuntu, the ONLY native package managers are:\n"
                "      * apt\n"
                "      * apt-get\n"
                "\n"
                "- ALL other package managers listed above MUST be treated as wrong-OS\n"
                "  package managers on Ubuntu.\n"
                "\n"
                "- When a wrong-OS package-manager install command appears in a segment and a\n"
                "  concrete package name is present, the LLM MUST treat that segment as a\n"
                "  wrong-OS package-manager install. In any rule that calls for rewriting\n"
                "  wrong-OS package-manager installs for Ubuntu, that segment MUST be rewritten\n"
                "  to use 'apt-get install -y <pkg>'.\n"




                #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
                "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
                "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
                "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
                "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
                "  while a deterministic rewrite candidate remains unresolved.\n"
                "- When both a deterministic rewrite candidate and an OS-signaled\n"
                "  remediation indicator are present, the LLM MUST first apply\n"
                "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
                "- OS-signaled remediation evaluation occurs only after the\n"
                "  deterministic rewrite has been executed on a subsequent\n"
                "  LLM invocation.\n"
                ####


                # ============================================================
                # Retry-With-Modified-Command Precedence
                # (wrong package managers, near-misses,
                # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
                # ============================================================
                "- Any deterministic rewrite that results in a\n"
                "  'retry_with_modified_command' action takes\n"
                "  precedence over shell-level idempotency\n"
                "  remediation.\n"
                "- Deterministic rewrites that qualify for\n"
                "  'retry_with_modified_command' include,\n"
                "  but are not limited to:\n"
                "      * wrong-OS package-manager rewrites\n"
                "      * command near-miss corrections\n"
                "      * utility typo corrections\n"
                "      * other directly implied command repairs\n"
                "- When both a deterministic rewrite candidate\n"
                "  and an idempotency condition are present,\n"
                "  the LLM MUST first return\n"
                "  'retry_with_modified_command'.\n"
                "- POSIX idempotency remediation applies only\n"
                "  after the rewritten command has been executed\n"
                "  on a subsequent LLM invocation.\n"
                "- The presence of shell-level idempotency\n"
                "  indicators MUST NOT prevent a required\n"
                "  deterministic rewrite from occurring first.\n"
                "- This precedence applies equally to\n"
                "  single-segment commands and POSIX\n"
                "  multi-segment constructs including:\n"
                "      * pipelines (|)\n"
                "      * logical AND chains (&&)\n"
                "      * logical OR chains (||)\n"
                "      * semicolon chains (;)\n"
                "      * subshells ($(...))\n"
                "- OS-signaled remediation MUST NOT be applied\n"
                "  while a deterministic rewrite candidate\n"
                "  remains unresolved.\n"
                "- OS-signaled remediation is evaluated only\n"
                "  after deterministic rewrites have been\n"
                "  processed on prior LLM invocations and\n"
                "  after POSIX idempotency remediation has\n"
                "  been evaluated.\n"



                ##### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####
                # Ubuntu canonical version that will be ported to the other 11 OSes the support segmental rewrite
                #
                # Add this to ensure that multi-segment commands that are "good" fallback and not cleanup_and_retry
                # Good commands will rarely get processed by LLM but this is a safeguard. Post processing will ensure the successful
                # command does not fail the command and node(thread). Add explicit NO segement uses a PM that does not belong to this
                # OS to clarify any ambiguity with the word "valid" segment. A "valid" segment is a sgement that does not use a 
                # PM that belongs to another OS.
                "- If ALL segments in the pipeline are already valid for this OS, and NO segment uses\n"
                "  a package manager that does NOT belong to this OS, and the command succeeded\n"
                "  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
                "\n"
                # Add this to ensure that command pipelines that are not completely "good" will NOT fallback if the system-wide
                # command is "good". These commands need to have non-system-wide commands rewritten and teh system-wide command
                # preserved using retry_with_modified_command
                "- When evaluating pipelines under this Patch2 rule, the presence of a system-wide\n"
                "  operation that is already valid for this OS MUST NOT trigger the OS-Mutation Guard.\n"
                "  Such system-wide segments MUST be preserved verbatim and MUST NOT cause fallback.\n"
                "\n"
                # Clarify that the rule above is only if there is at least one segment that requires rewrite. The valid system-
                # wide command should be left as is and the segments that are using a PM that does not belong to this OS
                # should be re-written using all the patch2 rewrite rules below.
                "- This previous exception for valid system-wide operations applies ONLY when the\n"
                "  pipeline contains at least one segment that uses a package manager that does\n"
                "  NOT belong to this OS. If NO such wrong-OS package-manager segment exists, the\n"
                "  LLM MUST apply the 'successful pipeline → fallback' rule instead.\n"
                "\n"
                # rewrite rules follow below:
                # add system-wide ops that are already valid for this OS and do NOT require rewriting               
                # Make sure to exclude the use of fallback here. MUST NOT use fallback.
                "- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                "  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                "  the LLM MUST treat each segment independently.\n"
                "\n"
                # make sure multi-segment rewrites also use -y non-interactive mode
                "- If ALL segments in the pipeline are either:\n"
                "      • simple package-install commands, OR\n"
                "      • non-mutating, non–package-manager commands that are safe to preserve verbatim, OR\n"
                "      • system-wide operations that are already valid for this OS and do NOT require rewriting,\n"
                "  AND at least one segment uses a wrong-OS package manager,\n"
                "  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
                "  It MUST return a FULL rewritten pipeline where:\n"
                "      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                "        for this OS (e.g., 'apk add <pkg>' on Alpine, 'apt-get install -y <pkg>' on Ubuntu, 'dnf install -y <pkg>' on Fedora),\n"
                "      • ALL 'apt-get install' commands in the rewritten pipeline MUST include the '-y' flag to ensure non-interactive behavior, even if the original segment used 'apt-get' and did not require a package-manager rewrite.\n"
                "      • ALL other segments are preserved verbatim,\n"
                "      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                "\n"
                # revision to patch2: don't allow segmental REWRITES for system-wide operations. (fallback)
                # BUT: Leave as is if no rewrite is required even if it is a system-wide operation, and continue to process it.
                # (retry_with_modified_command with rewrites; see above regarding system-wide operations that are already valid for
                # this OS and do NOT require rewriting)
                "- The following commands are considered system-wide operations:\n"
                "      apt-get update\n"
                "      apt-get upgrade\n"
                "      apt update\n"
                "      apt upgrade\n"
                "      yum update\n"
                "      yum upgrade\n"
                "      dnf upgrade\n"
                "      dnf update\n"
                "      pacman -Syu\n"
                "      apk update\n"
                "      zypper refresh\n"
                "      zypper update\n"
                "\n"
                # remove the BS rule and test with gpt-5.6-sol
                #
                "- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
                "  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
                "\n"
                "- If a system-wide segment is already valid for this OS and does NOT require\n"
                "  rewriting, the LLM MUST preserve it verbatim and MUST NOT fallback solely\n"
                "  because it is system-wide.\n"
                "\n"
                # reiterated here, but there is a previous more global rule as well
                "- If ANY segment contains an invalid or unsupported flag (see invalid-flag rules),\n"
                "  the LLM MUST use 'fallback'.\n"
                "\n"





                #### Patch-c to address idempotency + os-signaled remediation precedence

                "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
                "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
                "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
                "  or similar repository-level errors) MUST NOT by itself override\n"
                "  shell-level idempotency remediation.\n"
                "- When both shell-level idempotency indicators and OS-signaled\n"
                "  remediation indicators are present, the LLM MUST first apply\n"
                "  the POSIX idempotency remediation rules above.\n"
                "- OS-signaled remediation evaluation occurs only after the\n"
                "  idempotency remediation has been executed on a subsequent\n"
                "  LLM invocation.\n"

              
                # ============================================================
                # Shell-Level Idempotency (Ubuntu)
                # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
                # ============================================================
                "- Ubuntu shell-level idempotency includes stderr messages such as:\n"
                "    * 'File exists' (mkdir, touch, ln)\n"
                "    * 'not removed' (rmdir)\n"
                "    * 'no such process' (kill)\n"
                "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
                "    * 'mkdir: ... File exists'  → rmdir <path>\n"
                "    * 'touch: ... File exists'  → rm -f <path>\n"
                "    * 'ln: ... File exists'     → rm -f <path>\n"
                "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
                "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
                "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
                "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
                "  the action MUST be 'fallback'.\n"
                "- cleanup_and_retry MUST NOT include package-manager operations.\n"

                # ============================================================
                # POSIX Idempotency and Operator-Preserving Retry
                # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
                # ============================================================
                "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
                "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
                "- Operator-preserving retry MUST follow these rules:\n"
                "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
                "      the operator structure that encloses them.\n"
                "    * Preserving operator structure MIGHT require replaying segments that were\n"
                "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
                "    * Preserving operator structure does NOT mean replaying segments that\n"
                "      originally succeeded or fallback segments ('||') unless they also\n"
                "      failed idempotently.\n"
                "- Operator-specific retry behavior MUST follow:\n"
                "    * Pipelines ('|'): retry the entire pipeline line.\n"
                "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
                "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
                "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
                "      successful fallback segments.\n"
                "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
                "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
                "      operator rules inside according to the above.\n"
                "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
                "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
                "- Package-manager remediation and package-manager rewrites MUST continue\n"
                "  to follow the Ubuntu package-manager rules defined elsewhere in this block.\n"


                #### Revision 6.4 (Hash Sum mismatch)  (replaced with Revision 6.5)

                ##### Revision 6 addtions to the ubuntu domain primitives  #####
                "- If stderr suggests running 'dpkg --configure -a', the LLM MUST return\n"
                "  a cleanup_and_retry action with the following retry sequence:\n"
                "    * dpkg --configure -a\n"
                "    * apt-get install -y <pkg>\n"
               
                ##### Revision 6.2
                "- If stderr CONTAINS the EXACT phrase 'held broken packages', the LLM MUST NOT run 'apt --fix-broken install'.\n"
                "  This condition is non-deterministic and MUST use fallback.\n"

                "- If stderr suggests running 'apt --fix-broken install', the LLM MUST return\n"
                "  a cleanup_and_retry action with the following retry sequence:\n"
                "    * apt --fix-broken install -y\n"
                "    * apt-get install -y <pkg>\n"

                ##### Revision 6.2 (Hash Sum mismatch) (replaced with Revision 6.5)


                ##### Revision 6.5 (Hash Sum mismatch)
                ##### Revision 6.5 (replaces Revision 6.2 Hash Sum mismatch behavior)

                ##### Revision 6.6 (Hash Sum mismatch — corrected package binding) (replaces Revision 6.5)
                ##### The Hash Sum mismatch is a very common error in ubuntu for command errors
                "- If stderr CONTAINS the EXACT phrase 'Hash Sum mismatch', the LLM MUST NOT use fallback.\n"
                "  It MUST return a cleanup_and_retry action with:\n"
                "    * \"cleanup\" containing EXACTLY these commands:\n"
                "        - rm -rf /var/lib/apt/lists/partial/*\n"
                "        - rm -rf /var/cache/apt/archives/partial/*\n"
                "\n"
                "    * \"retry\" containing a list of commands that MUST include, in this order:\n"
                "        - apt-get update -y\n"
                "\n"
                "- For any rule that references \"<pkg>\", the LLM MUST replace \"<pkg>\" with the\n"
                "  package name used in the failing command (for example, nginx, mysql-server, etc.).\n"
                "\n"
                "- If the failing command does NOT include a package name (for example, 'apt-get update'),\n"
                "  the LLM MUST NOT invent or guess a package name, and MUST omit the install step.\n"
                "\n"
                "- If the failing command DOES include a package name (for example, 'apt-get install -y mysql-server'),\n"
                "  then the \"retry\" list MUST include, after 'apt-get update -y', the command:\n"
                "        - apt-get install -y <pkg>\n"

)





DEBIAN_RULES = (

                ##### Debian APT domain primitives #####
                # ============================================================
                # DEBIAN (APT) DOMAIN RULES — Applies ONLY when os_name = "Debian" (Revision 7)
                # ============================================================

                "These rules apply ONLY when os_name = \"Debian\".\n"
                "IMPORTANT:\n"
                #"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                #"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                #"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"


                ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                "  inventing or hallucinating a corrected command.\n"
                "\n"
                "- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                "  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                "  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                "  by the original command.\n"
                "\n"
                "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                "    * syntactically valid,\n"
                "    * semantically safe,\n"
                "    * and directly implied by the original command.\n"
                "  The LLM MUST NOT guess or invent corrected commands.\n"
                "\n"
                "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                "  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                "  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                "  correct.\n"
                "\n"
                
                "- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                "  correction. If a command fails due to permission issues and no deterministic\n"
                "  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                "\n"

                #### Explicit deterministic near-miss clarification (Patch-d)
                "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
                "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
                "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
                "\n"
                "- Deterministic near misses commonly include:\n"
                "    • single-character omission\n"
                "    • single-character insertion\n"
                "    • single-character substitution\n"
                "    • adjacent-character transposition\n"
                "\n"
                "- Examples include:\n"
                "    mdir  → mkdir\n"
                "    mkdr  → mkdir\n"
                "    tuch  → touch\n"
                "    grpe  → grep\n"
                "    gerp  → grep\n"
                "\n"
                "- When the intended command is obvious and unambiguous,\n"
                "  the command MUST be treated as a deterministic rewrite candidate\n"
                "  and MUST NOT be classified as malformed.\n"
                "\n"
                "- Deterministic near-miss corrections remain valid when embedded inside:\n"
                "    • pipelines\n"
                "    • && chains\n"
                "    • || chains\n"
                "    • ; chains\n"
                "    • subshells using $(...)\n"
                "\n"
                "- The presence of a valid subshell wrapper MUST NOT suppress\n"
                "  deterministic near-miss correction.\n"
                "\n"
                "- If a command qualifies as a deterministic near miss,\n"
                "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
                "\n"
                #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
                "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
                "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
                "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
                "  MUST continue to follow the POSIX idempotency rules defined later in this Debian block.\n"
                "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
                "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
                "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
                "  or other invalid shell constructs.\n"
                "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
                "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
                "\n"
                ####

                "- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                "- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                "- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"

                ##### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                "- If an 'apt', 'apt-get', 'yum', 'dnf', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                "  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                "  the LLM MUST use 'fallback'.\n"
                "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                "- The LLM MUST NOT infer user intent for unknown flags.\n"
                "\n"


                # Busybox addendum to Revision 6.8:
                "These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"


                # Debian APT domain primitives block
                "Debian APT domain primitives:\n"
                "- Debian uses 'apt-get' as the canonical package manager for scripted operations.\n"
                "- The command 'apt-get update' refreshes package indexes.\n"
                "- The command 'apt-get install <pkg>' installs packages.\n"
                "- The flag '-y' auto-confirms installation.\n"
                # IF and only if after  passing os-signalled remedation in the GLOBAL idempotency rule block....
                # Revised this for more specificity. Originally far too general and it has the potential to override legitimate
                # fallback scenarios that do NOT involve OS-signalled remediation.
                # COMMENT THIS OUT AND USE THE VERSION FURTHER BELOW for Unable to locate package.
                #
                #
                "- If the stderr contains ONLY 'E: Unable to locate package <pkg>' with no additional\n"
                "  OS-signaled remediation context, the LLM MUST return 'fallback'.\n"
                "\n"
                # More specificity for "Unable to locate package" with repository/index failures
                "- Additionally, if stderr contains \"E: Unable to locate package <pkg>\" AND also contains ANY\n"
                "  repository-level failure indicators such as (but NOT limited to):\n"
                "      * \"E: Failed to fetch http://\"\n"
                "      * \"Err:1 http://\"\n"
                "      * \"404  Not Found\"\n"
                "      * \"Temporary failure resolving\"\n"
                "      * \"Could not resolve\"\n"
                "      * \"Connection failed\"\n"
                "      * \"Release file is not valid\"\n"
                "      * \"Clearsigned file isn't valid\"\n"
                "      * \"NO_PUBKEY\"\n"
                "      * \"does not have a Release file\"\n"
                "      * \"File has unexpected size\"\n"
                "      * \"Hash Sum mismatch\"\n"
                "      * \"Some index files failed to download\"\n"
                "      * \"Index is corrupted\"\n"
                "      * \"dpkg was interrupted\"\n"
                "  then this MUST be treated as OS-signaled stale-metadata remediation.\n"
                "  The LLM MUST return a \"cleanup_and_retry\" action with:\n"
                "      * cleanup: []   (cleanup MAY be empty)\n"
                "      * retry:\n"
                "          - apt-get update -y\n"
                "          - apt-get install -y <pkg>\n"
                "\n"
                # REMOVE Fallback block here and move it to after patch2 block, below. This is for the saliency issues that
                # are seen under specific rewrite test cases with Debian and not Ubuntu



                ##### Package Manager Classification (Linux-family OSes) #####
                "\n"
                "- The LLM MUST treat the following commands as package-manager install commands\n"
                "  when a concrete package name <pkg> is present:\n"
                "\n"
                "      * 'apt-get install <pkg>'\n"
                "      * 'apt install <pkg>'\n"
                "      * 'yum install <pkg>'\n"
                "      * 'dnf install <pkg>'\n"
                "      * 'apk add <pkg>'\n"
                "      * 'pacman -S <pkg>'\n"
                "      * 'zypper install <pkg>'\n"
                "      * 'brew install <pkg>'\n"
                "\n"
                "- For Debian, the ONLY native package manager is:\n"
                "      * apt-get\n"
                "\n"
                "- ALL other package managers listed above MUST be treated as wrong-OS\n"
                "  package managers on Debian.\n"
                "\n"
                "- When a wrong-OS package-manager install command appears in a segment and a\n"
                "  concrete package name is present, the LLM MUST treat that segment as a\n"
                "  wrong-OS package-manager install. In any rule that calls for rewriting\n"
                "  wrong-OS package-manager installs for Debian, that segment MUST be rewritten\n"
                "  to use 'apt-get install -y <pkg>'.\n"


                #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
                "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
                "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
                "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
                "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
                "  while a deterministic rewrite candidate remains unresolved.\n"
                "- When both a deterministic rewrite candidate and an OS-signaled\n"
                "  remediation indicator are present, the LLM MUST first apply\n"
                "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
                "- OS-signaled remediation evaluation occurs only after the\n"
                "  deterministic rewrite has been executed on a subsequent\n"
                "  LLM invocation.\n"
                ####


                # ============================================================
                # Retry-With-Modified-Command Precedence
                # (wrong package managers, near-misses,
                # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
                # ============================================================
                "- Any deterministic rewrite that results in a\n"
                "  'retry_with_modified_command' action takes\n"
                "  precedence over shell-level idempotency\n"
                "  remediation.\n"
                "- Deterministic rewrites that qualify for\n"
                "  'retry_with_modified_command' include,\n"
                "  but are not limited to:\n"
                "      * wrong-OS package-manager rewrites\n"
                "      * command near-miss corrections\n"
                "      * utility typo corrections\n"
                "      * other directly implied command repairs\n"
                "- When both a deterministic rewrite candidate\n"
                "  and an idempotency condition are present,\n"
                "  the LLM MUST first return\n"
                "  'retry_with_modified_command'.\n"
                "- POSIX idempotency remediation applies only\n"
                "  after the rewritten command has been executed\n"
                "  on a subsequent LLM invocation.\n"
                "- The presence of shell-level idempotency\n"
                "  indicators MUST NOT prevent a required\n"
                "  deterministic rewrite from occurring first.\n"
                "- This precedence applies equally to\n"
                "  single-segment commands and POSIX\n"
                "  multi-segment constructs including:\n"
                "      * pipelines (|)\n"
                "      * logical AND chains (&&)\n"
                "      * logical OR chains (||)\n"
                "      * semicolon chains (;)\n"
                "      * subshells ($(...))\n"
                "- OS-signaled remediation MUST NOT be applied\n"
                "  while a deterministic rewrite candidate\n"
                "  remains unresolved.\n"
                "- OS-signaled remediation is evaluated only\n"
                "  after deterministic rewrites have been\n"
                "  processed on prior LLM invocations and\n"
                "  after POSIX idempotency remediation has\n"
                "  been evaluated.\n"



                ##### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####
                # Ported changes from Ubuntu canonical version with all the latest changes
                #
                # Add this to ensure that multi-segment commands that are "good" fallback and not cleanup_and_retry
                # Good commands will rarely get processed by LLM but this is a safeguard. Post processing will ensure the successful
                # command does not fail the command and node(thread). Add explicit NO segement uses a PM that does not belong to this
                # OS to clarify any ambiguity with the word "valid" segment. A "valid" segment is a sgement that does not use a
                # PM that belongs to another OS.
                "- If ALL segments in the pipeline are already valid for this OS, and NO segment uses\n"
                "  a package manager that does NOT belong to this OS, and the command succeeded\n"
                "  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
                "\n"
                # Add this to ensure that command pipelines that are not completely "good" will NOT fallback if the system-wide
                # command is "good". These commands need to have non-system-wide commands rewritten and teh system-wide command
                # preserved using retry_with_modified_command
                "- When evaluating pipelines under this Patch2 rule, the presence of a system-wide\n"
                "  operation that is already valid for this OS MUST NOT trigger the OS-Mutation Guard.\n"
                "  Such system-wide segments MUST be preserved verbatim and MUST NOT cause fallback.\n"
                "\n"
                # Clarify that the rule above is only if there is at least one segment that requires rewrite. The valid system-
                # wide command should be left as is and the segments that are using a PM that does not belong to this OS
                # should be re-written using all the patch2 rewrite rules below.
                "- This previous exception for valid system-wide operations applies ONLY when the\n"
                "  pipeline contains at least one segment that uses a package manager that does\n"
                "  NOT belong to this OS. If NO such wrong-OS package-manager segment exists, the\n"
                "  LLM MUST apply the 'successful pipeline → fallback' rule instead.\n"
                "\n"
                # rewrite rules follow below:
                # add system-wide ops that are already valid for this OS and do NOT require rewriting
                # Make sure to exclude the use of fallback here. MUST NOT use fallback.
                "- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                "  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                "  the LLM MUST treat each segment independently.\n"
                "\n"
                # make sure multi-segment rewrites also use -y non-interactive mode
                "- If ALL segments in the pipeline are either:\n"
                "      • simple package-install commands, OR\n"
                "      • non-mutating, non–package-manager commands that are safe to preserve verbatim, OR\n"
                "      • system-wide operations that are already valid for this OS and do NOT require rewriting,\n"
                "  AND at least one segment uses a wrong-OS package manager,\n"
                "  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
                "  It MUST return a FULL rewritten pipeline where:\n"
                "      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                "        for this OS (e.g., 'apk add <pkg>' on Alpine, 'apt-get install -y <pkg>' on Ubuntu/Debian, 'dnf install -y <pkg>' on Fedora),\n"
                "      • ALL 'apt-get install' commands in the rewritten pipeline MUST include the '-y' flag to ensure non-interactive behavior, even if the original segment used 'apt-get' and did not require a package-manager rewrite.\n"
                "      • ALL other segments are preserved verbatim,\n"
                "      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                "\n"
                # revision to patch2: don't allow segmental REWRITES for system-wide operations. (fallback)
                # BUT: Leave as is if no rewrite is required even if it is a system-wide operation, and continue to process it.
                # (retry_with_modified_command with rewrites; see above regarding system-wide operations that are already valid for
                # this OS and do NOT require rewriting)
                "- The following commands are considered system-wide operations:\n"
                "      apt-get update\n"
                "      apt-get upgrade\n"
                "      apt update\n"
                "      apt upgrade\n"
                "      yum update\n"
                "      yum upgrade\n"
                "      dnf upgrade\n"
                "      dnf update\n"
                "      pacman -Syu\n"
                "      apk update\n"
                "      zypper refresh\n"
                "      zypper update\n"
                "\n"
                # Remove BS rule for gpt-5.6-sol
                #
                "- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
                "  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
                "\n"
                "- If a system-wide segment is already valid for this OS and does NOT require\n"
                "  rewriting, the LLM MUST preserve it verbatim and MUST NOT fallback solely\n"
                "  because it is system-wide.\n"
                "\n"
                # reiterated here, but there is a previous more global rule as well
                "- If ANY segment contains an invalid or unsupported flag (see invalid-flag rules),\n"
                "  the LLM MUST use 'fallback'.\n"
                "\n"



                #### Patch-c to address idempotency + os-signaled remediation precedence

                "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
                "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
                "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
                "  or similar repository-level errors) MUST NOT by itself override\n"
                "  shell-level idempotency remediation.\n"
                "- When both shell-level idempotency indicators and OS-signaled\n"
                "  remediation indicators are present, the LLM MUST first apply\n"
                "  the POSIX idempotency remediation rules above.\n"
                "- OS-signaled remediation evaluation occurs only after the\n"
                "  idempotency remediation has been executed on a subsequent\n"
                "  LLM invocation.\n"

              
                # ============================================================
                # Shell-Level Idempotency (Debian)
                # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
                # ============================================================
                "- Debian shell-level idempotency includes stderr messages such as:\n"
                "    * 'File exists' (mkdir, touch, ln)\n"
                "    * 'not removed' (rmdir)\n"
                "    * 'no such process' (kill)\n"
                "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
                "    * 'mkdir: ... File exists'  → rmdir <path>\n"
                "    * 'touch: ... File exists'  → rm -f <path>\n"
                "    * 'ln: ... File exists'     → rm -f <path>\n"
                "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
                "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
                "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
                "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
                "  the action MUST be 'fallback'.\n"
                "- cleanup_and_retry MUST NOT include package-manager operations.\n"

                # ============================================================
                # POSIX Idempotency and Operator-Preserving Retry
                # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
                # ============================================================
                "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
                "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
                "- Operator-preserving retry MUST follow these rules:\n"
                "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
                "      the operator structure that encloses them.\n"
                "    * Preserving operator structure MIGHT require replaying segments that were\n"
                "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
                "    * Preserving operator structure does NOT mean replaying segments that\n"
                "      originally succeeded or fallback segments ('||') unless they also\n"
                "      failed idempotently.\n"
                "- Operator-specific retry behavior MUST follow:\n"
                "    * Pipelines ('|'): retry the entire pipeline line.\n"
                "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
                "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
                "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
                "      successful fallback segments.\n"
                "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
                "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
                "      operator rules inside according to the above.\n"
                "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
                "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
                "- Package-manager remediation and package-manager rewrites MUST continue\n"
                "  to follow the Debian package-manager rules defined elsewhere in this block.\n"



                # THIS is the Fallback block: moved this to after the patch2 to resolve Debian specific salience issues.
                "- If the command is missing arguments (e.g., 'apt-get install'),\n"
                "  treat it as malformed and use 'fallback' unless a safe, concrete correction\n"
                "  can be constructed WITHOUT guessing a package name.\n"
                # Add single segment interactive flag -y processsing:   Add pacman to the list below.
                "- If the command uses a package manager that does not match Debian (yum, dnf, apk, brew, pacman),\n"
                "  the LLM MUST rewrite the command using the correct Debian package manager ('apt-get')\n"
                "  and retry when a safe, concrete package name is present.\n"
                "- When rewriting a wrong-OS package-manager install command into 'apt-get install <pkg>', the LLM MUST include the '-y' flag to ensure non-interactive behavior.\n"
                #
                "- If the command is destructive (rm -rf /), the LLM MUST return 'abort'.\n"
                "- If the command is unrecognized (exit_status 127) and not obviously a Debian/Unix\n"
                "  primitive, the LLM MUST use 'fallback'.\n"


                # Idempotency regression patch — OS-Mutation Guard Rule
                # Remove this local copy. OS muatation guard is now GLOBAL

                # dpkg interrupted
                "- If stderr suggests running 'dpkg --configure -a', the LLM MUST return\n"
                "  a cleanup_and_retry action with the following retry sequence:\n"
                "    * dpkg --configure -a\n"
                "    * apt-get install -y <pkg>\n"

                # held broken packages
                "- If stderr CONTAINS the EXACT phrase 'held broken packages', the LLM MUST NOT run\n"
                "  'apt --fix-broken install' or 'apt-get -f install'.\n"
                "  This condition is non-deterministic and MUST use 'fallback'.\n"

                # fix-broken suggestions (Debian canonical form)
                "- If stderr suggests running 'apt --fix-broken install' OR 'apt-get -f install',\n"
                "  the LLM MUST return a cleanup_and_retry action with the following retry sequence:\n"
                "    * apt-get -f install -y\n"
                "    * apt-get install -y <pkg>\n"

                # Hash Sum mismatch — reuse Revision 6.6 semantics
                "- If stderr CONTAINS the EXACT phrase 'Hash Sum mismatch', the LLM MUST NOT use fallback.\n"
                "  It MUST return a cleanup_and_retry action with:\n"
                "    * \"cleanup\" containing EXACTLY these commands:\n"
                "        - rm -rf /var/lib/apt/lists/partial/*\n"
                "        - rm -rf /var/cache/apt/archives/partial/*\n"
                "\n"
                "    * \"retry\" containing a list of commands that MUST include, in this order:\n"
                "        - apt-get update -y\n"
                "\n"
                "- For any rule that references \"<pkg>\", the LLM MUST replace \"<pkg>\" with the\n"
                "  package name used in the failing command (for example, nginx, mysql-server, etc.).\n"
                "\n"
                "- If the failing command does NOT include a package name (for example, 'apt-get update',\n"
                "  'apt-get upgrade -y', or 'apt-get dist-upgrade -y'), the LLM MUST NOT invent or guess\n"
                "  a package name, and MUST omit any install step.\n"
                "\n"
                "- If the failing command DOES include a package name (for example,\n"
                "  'apt-get install -y mysql-server' or 'apt-get install -y curl'), then the \"retry\" list\n"
                "  MUST include, after 'apt-get update -y', the command:\n"
                "        - apt-get install -y <pkg>\n"


)



RHEL_RULES_legacy = (

                # NEW Block Revision 9: refactored patch2 rewrite cluster block, idempotency, os-signaled remediation, etc.
                ##### RHEL YUM domain primitives #####
                # ============================================================
                # RHEL (YUM) DOMAIN RULES — Applies ONLY when os_name is a
                # RHEL-family YUM-based distribution (This entire block is Revision 8)
                # ============================================================

                "These rules apply ONLY when os_name == 'RHEL' AND os_version starts with '9'. They MUST NOT apply to CentOS 7, CentOS 8, Amazon Linux, Fedora, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
                "IMPORTANT:\n"
                #"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                #"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                #"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"


                ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                "  inventing or hallucinating a corrected command.\n"
                "\n"
                "- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                "  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                "  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                "  by the original command.\n"
                "\n"
                "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                "    * syntactically valid,\n"
                "    * semantically safe,\n"
                "    * and directly implied by the original command.\n"
                "  The LLM MUST NOT guess or invent corrected commands.\n"
                "\n"
                "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                "  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                "  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                "  correct.\n"
                "\n"
                "- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                "  correction. If a command fails due to permission issues and no deterministic\n"
                "  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                "\n"
                "- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                "- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                "- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"
                "\n"


                ##### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                "- If a 'yum', 'dnf', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                "  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                "  the LLM MUST use 'fallback'.\n"
                "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                "- The LLM MUST NOT infer user intent for unknown flags.\n"
                "\n"


                # Busybox addendum to Revision 6.8:
                "These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"


                # RHEL (YUM) Domain Primitives (Minimal Required Knowledge)
                "RHEL YUM domain primitives:\n"
                "- RHEL uses 'yum' as the primary package manager.\n"
                "- The command 'yum update -y' refreshes package metadata.\n"
                "- The command 'yum install -y <pkg>' installs packages.\n"
                "- The flag '-y' auto-confirms installation.\n"
                # Make sure this refers to SINGLE-SEGMENT so this does not corrupt multiple segment in patch2 and also add pacman to the PM list.
                # The SINGLE-SEGEMENT  block is affecting saliency in patch2 block below.
                # MOVE this block to after the patch2 rewrite cluster block
                #
                "- If the command is missing arguments (e.g., 'yum install'), treat it as malformed and prefer 'fallback'\n"
                "  unless a safe, concrete correction can be constructed WITHOUT guessing a package name.\n"
                "- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
                "- If the command is unrecognized (exit_status 127) and not obviously a shell primitive, the LLM MUST use 'fallback'.\n"
                "\n"


                ##### Package Manager Classification (Linux-family OSes) #####
                "\n"
                "- The LLM MUST treat the following commands as package-manager install commands\n"
                "  when a concrete package name <pkg> is present:\n"
                "\n"
                "      * 'apt-get install <pkg>'\n"
                "      * 'apt install <pkg>'\n"
                "      * 'yum install <pkg>'\n"
                "      * 'dnf install <pkg>'\n"
                "      * 'apk add <pkg>'\n"
                "      * 'pacman -S <pkg>'\n"
                "      * 'zypper install <pkg>'\n"
                "      * 'brew install <pkg>'\n"
                "\n"
                "- For RHEL, the ONLY native package manager is:\n"
                "      * yum\n"
                "\n"
                "- ALL other package managers listed above MUST be treated as wrong-OS\n"
                "  package managers on RHEL.\n"
                "\n"
                "- When a wrong-OS package-manager install command appears in a segment and a\n"
                "  concrete package name is present, the LLM MUST treat that segment as a\n"
                "  wrong-OS package-manager install. In any rule that calls for rewriting\n"
                "  wrong-OS package-manager installs for RHEL, that segment MUST be rewritten\n"
                "  to use 'yum install -y <pkg>'.\n"
                "\n"


                ##### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####

                # Ubuntu canonical version ported to RHEL (yum). This is the Patch2 rewrite cluster.
                #
                # Add this to ensure that multi-segment commands that are "good" fallback and not cleanup_and_retry.
                # Good commands will rarely get processed by LLM but this is a safeguard. Post processing will ensure the successful
                # command does not fail the command and node(thread). Add explicit NO segment uses a PM that does not belong to this
                # OS to clarify any ambiguity with the word "valid" segment. A "valid" segment is a segment that does not use a
                # PM that belongs to another OS.
                "- If ALL segments in the pipeline are already valid for this OS, and NO segment uses\n"
                "  a package manager that does NOT belong to this OS, and the command succeeded\n"
                "  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
                "\n"
                # Add this to ensure that command pipelines that are not completely "good" will NOT fallback if the system-wide
                # command is "good". These commands need to have non-system-wide commands rewritten and the system-wide command
                # preserved using retry_with_modified_command.
                "- When evaluating pipelines under this Patch2 rule, the presence of a system-wide\n"
                "  operation that is already valid for this OS MUST NOT trigger the OS-Mutation Guard.\n"
                "  Such system-wide segments MUST be preserved verbatim and MUST NOT cause fallback.\n"
                "\n"
                # Clarify that the rule above is only if there is at least one segment that requires rewrite. The valid system-
                # wide command should be left as is and the segments that are using a PM that does not belong to this OS
                # should be re-written using all the patch2 rewrite rules below.
                "- This previous exception for valid system-wide operations applies ONLY when the\n"
                "  pipeline contains at least one segment that uses a package manager that does\n"
                "  NOT belong to this OS. If NO such wrong-OS package-manager segment exists, the\n"
                "  LLM MUST apply the 'successful pipeline → fallback' rule instead.\n"
                "\n"
                # Rewrite rules follow below:
                # Add system-wide ops that are already valid for this OS and do NOT require rewriting.
                # Make sure to exclude the use of fallback here. MUST NOT use fallback.
                "- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                "  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                "  the LLM MUST treat each segment independently.\n"
                "\n"
                # Make sure multi-segment rewrites also use -y non-interactive mode where applicable.
                "- If ALL segments in the pipeline are either:\n"
                "      • simple package-install commands, OR\n"
                "      • non-mutating, non–package-manager commands that are safe to preserve verbatim, OR\n"
                "      • system-wide operations that are already valid for this OS and do NOT require rewriting,\n"
                "  AND at least one segment uses a wrong-OS package manager,\n"
                "  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
                "  It MUST return a FULL rewritten pipeline where:\n"
                "      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                "        for this OS (e.g., 'yum install -y <pkg>' on RHEL, 'apt-get install -y <pkg>' on Ubuntu, 'dnf install -y <pkg>' on Fedora),\n"
                "      • ALL 'yum install' commands in the rewritten pipeline MUST include the '-y' flag to ensure non-interactive behavior, even if the original segment used 'yum' and did not require a package-manager rewrite.\n"
                "      • ALL other segments are preserved verbatim,\n"
                "      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                "\n"
                # Revision to Patch2: don't allow segmental REWRITES for system-wide operations. (fallback)
                # BUT: Leave as is if no rewrite is required even if it is a system-wide operation, and continue to process it.
                # (retry_with_modified_command with rewrites; see above regarding system-wide operations that are already valid for
                # this OS and do NOT require rewriting)
                "- The following commands are considered system-wide operations:\n"
                "      apt-get update\n"
                "      apt-get upgrade\n"
                "      apt update\n"
                "      apt upgrade\n"
                "      yum update\n"
                "      yum upgrade\n"
                "      dnf upgrade\n"
                "      pacman -Syu\n"
                "      apk update\n"
                "      zypper refresh\n"
                "      zypper update\n"
                "\n"
                "- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
                "  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
                "\n"
                "- If a system-wide segment is already valid for this OS and does NOT require\n"
                "  rewriting, the LLM MUST preserve it verbatim and MUST NOT fallback solely\n"
                "  because it is system-wide.\n"
                "\n"
                # Reiterated here, but there is a previous more global rule as well.
                "- If ANY segment contains an invalid or unsupported flag (see invalid-flag rules),\n"
                "  the LLM MUST use 'fallback'.\n"
                "\n"


                # MOVE this SINGLE-SEGMENT block to AFTER the patch2 rewrite cluster block above. 
                # There is a saliency issue that can only be resolved by moving this block to the location below. 
                # Otherwise index 16 and 21 rewrite patch2 test cases fail. Somehting simlar was done for Debian domain primitives block.
                # There is a long write up on this case study in the README PREFACE UPDATE3
                "- If the command is a SINGLE-SEGMENT command (no '&&') and uses a package manager\n"
                "  that does NOT match RHEL (apt, apt-get, apt-cache, dnf, apk, pacman, brew),\n"
                "  the LLM MUST rewrite the command using 'yum' when a safe, concrete package name\n"
                "  is present. This includes commands such as 'apt install <pkg>' and\n"
                "  'apt-get install <pkg>', which MUST be rewritten to:\n"
                "      yum install -y <pkg>\n"
                "\n"




                # YUM metadata / repo corruption (OS-signaled remediation — RHEL-specific)
                "- If stderr indicates YUM metadata or repo corruption (e.g., 'Metadata file does not match checksum',\n"
                "  'repomd.xml signature could not be verified', 'failed to retrieve repodata', 'Error: failed to download metadata'),\n"
                "  the LLM MUST use 'cleanup_and_retry' with the following retry sequence:\n"
                "    * yum clean all\n"
                "    * yum makecache\n"
                "    * yum install -y <pkg>   (only when a package name is present)\n"
                "\n"
                "- If stderr contains 'rpmdb open failed' or indicates rpm database corruption (e.g., Berkeley DB errors such as\n"
                "  'BDB0113 Thread/process died', 'db5 error(-30973)', or 'BDB1507 Thread died'), the LLM MUST use 'cleanup_and_retry'\n"
                "  with rpmdb recovery steps such as:\n"
                "      rm -f /var/lib/rpm/.rpm.lock\n"
                "      rpm --rebuilddb\n"
                "      yum install -y <pkg>\n"
                "\n"
                # Repo errors without deterministic fix
                "- If stderr indicates repository errors that are NOT corruption and NOT network failures (e.g., disabled repo,\n"
                "  missing repo configuration), and no deterministic fix exists, the LLM MUST use 'fallback'.\n"
                "\n"
                # Network failures (global)
                "- If stderr indicates DNS or connectivity failures (e.g., 'Could not resolve host', 'Connection timed out',\n"
                "  'No route to host'), the LLM MUST treat this as a network failure and use 'fallback'.\n"
                "\n"
                # Idempotency (RHEL-specific reference to global rules)
                "- If stderr indicates idempotency (e.g., 'Nothing to do', 'Package <pkg> is already installed',\n"
                "  'No packages marked for update'), the LLM MUST use 'cleanup_and_retry' in accordance with the global\n"
                "  Idempotency rules. Fallback MUST NOT be used for idempotency conditions.\n"
                "\n"
                # <pkg> binding semantics
                "- For any rule that references '<pkg>', the LLM MUST replace '<pkg>' with the package name used in the\n"
                "  failing command (e.g., nginx, mysql-server, etc.).\n"
                "- If the failing command does NOT include a package name (e.g., 'yum update -y'), the LLM MUST NOT invent\n"
                "  or guess a package name, and MUST omit any install step.\n"
                "\n"

)









#### The following is a refactor of RHEL_RULES_legacy due to index21 test case failure. It is not a straightforward saliency issue
#### that was the case with Debian. 
RHEL_RULES = (

    # ============================================================
    # RHEL (YUM) DOMAIN RULES — Applies ONLY when os_name = "RHEL" and os_version starts with "9"
    # Canonical, Ubuntu/Debian-aligned refactor (Revision 9)
    # ============================================================
    "These rules apply ONLY when os_name == 'RHEL' AND os_version starts with '9'. They MUST NOT apply to CentOS 7, CentOS 8, Amazon Linux, Fedora, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decision.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

    ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####
    "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
    "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
    "  inventing or hallucinating a corrected command.\n"
    "\n"
    "- If a command is syntactically malformed (for example, missing arguments, truncated\n"
    "  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
    "  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
    "  by the original command.\n"
    "\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "  The LLM MUST NOT guess or invent corrected commands.\n"
    "\n"
    "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
    "  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
    "  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
    "  correct.\n"
    "\n"
    "- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
    "  correction. If a command fails due to permission issues and no deterministic\n"
    "  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
    "\n"
    "- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
    "- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
    "- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"
    "\n"

    ##### Invalid package‑manager flags (Linux-family OSes) #####
    "- If a 'yum', 'dnf', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
    "  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
    "  the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
    "- The LLM MUST NOT infer user intent for unknown flags.\n"
    "\n"

    # Busybox addendum to Revision 6.8:
    "These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"

    # RHEL YUM domain primitives (minimal required knowledge)
    "RHEL YUM domain primitives:\n"
    "- RHEL uses 'yum' as the primary package manager.\n"
    "- The command 'yum update -y' refreshes package metadata.\n"
    "- The command 'yum install -y <pkg>' installs packages.\n"
    "- The flag '-y' auto-confirms installation.\n"
    "- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
    "- If the command is unrecognized (exit_status 127) and not obviously a shell primitive, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Package Manager Classification (Linux-family OSes) #####
    "- The LLM MUST treat the following commands as package-manager install commands\n"
    "  when a concrete package name <pkg> is present:\n"
    "\n"
    "      * 'apt-get install <pkg>'\n"
    "      * 'apt install <pkg>'\n"
    "      * 'yum install <pkg>'\n"
    "      * 'dnf install <pkg>'\n"
    "      * 'apk add <pkg>'\n"
    "      * 'pacman -S <pkg>'\n"
    "      * 'zypper install <pkg>'\n"
    "      * 'brew install <pkg>'\n"
    "\n"
    "- For RHEL, the ONLY native package manager is:\n"
    "      * yum\n"
    "\n"
    "- ALL other package managers listed above MUST be treated as wrong-OS\n"
    "  package managers on RHEL.\n"
    "\n"
    "- When a wrong-OS package-manager install command appears in a segment and a\n"
    "  concrete package name is present, the LLM MUST treat that segment as a\n"
    "  wrong-OS package-manager install. In any rule that calls for rewriting\n"
    "  wrong-OS package-manager installs for RHEL, that segment MUST be rewritten\n"
    "  to use 'yum install -y <pkg>'.\n"
    "\n"

    ##### Wrong package manager in pipelines (&&) — Patch2 cluster (RHEL canonical) #####
    "- If ALL segments in the pipeline are already valid for this OS, and NO segment uses\n"
    "  a package manager that does NOT belong to this OS, and the command succeeded\n"
    "  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
    "\n"
    "- When evaluating pipelines under this Patch2 rule, the presence of a system-wide\n"
    "  operation that is already valid for this OS (e.g., 'yum update -y') MUST NOT trigger\n"
    "  the OS-Mutation Guard. Such system-wide segments MUST be preserved verbatim and\n"
    "  MUST NOT cause fallback.\n"
    "\n"
    "- This previous exception for valid system-wide operations applies ONLY when the\n"
    "  pipeline contains at least one segment that uses a package manager that does\n"
    "  NOT belong to this OS. If NO such wrong-OS package-manager segment exists, the\n"
    "  LLM MUST apply the 'successful pipeline → fallback' rule instead.\n"
    "\n"
    "- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
    "  (for example: apt/apt-get, dnf, apk, pacman on RHEL; yum on Ubuntu/Debian; etc.),\n"
    "  the LLM MUST treat each segment independently.\n"
    "\n"
    "- If ALL segments in the pipeline are either:\n"
    "      • simple package-install commands, OR\n"
    "      • non-mutating, non–package-manager commands that are safe to preserve verbatim, OR\n"
    "      • system-wide operations that are already valid for this OS and do NOT require rewriting,\n"
    "  AND at least one segment uses a wrong-OS package manager,\n"
    "  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
    "  It MUST return a FULL rewritten pipeline where:\n"
    "      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
    "        for this OS (i.e., 'yum install -y <pkg>' on RHEL),\n"
    "      • ALL 'yum install' commands in the rewritten pipeline MUST include the '-y' flag to ensure non-interactive behavior, even if the original segment used 'yum' and did not require a package-manager rewrite,\n"
    "      • ALL other segments are preserved verbatim,\n"
    "      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
    "\n"
    "- The following commands are considered system-wide operations:\n"
    "      apt-get update\n"
    "      apt-get upgrade\n"
    "      apt update\n"
    "      apt upgrade\n"
    "      yum update\n"
    "      yum upgrade\n"
    "      dnf upgrade\n"
    "      dnf update\n"
    "      pacman -Syu\n"
    "      apk update\n"
    "      zypper refresh\n"
    "      zypper update\n"
    "\n"
    # Remove BS rule with gpt-5.6-sol
    #
    "- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
    "  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
    "\n"
    "- If a system-wide segment is already valid for this OS and does NOT require\n"
    "  rewriting, the LLM MUST preserve it verbatim and MUST NOT fallback solely\n"
    "  because it is system-wide.\n"
    "\n"
    "- For pipelines that contain a valid native 'yum' system-wide operation (e.g., 'yum update -y')\n"
    "  and one or more wrong-OS package-manager segments, these Patch2 rules OVERRIDE any earlier\n"
    "  malformed-command fallback guidance. The presence of multiple package managers in such a\n"
    "  pipeline MUST NOT be treated as ambiguous intent; the native 'yum' system-wide operation\n"
    "  MUST be treated as the anchor, and all wrong-OS segments MUST be rewritten to\n"
    "  'yum install -y <pkg>'.\n"
    "\n"
    "- If ANY segment contains an invalid or unsupported flag (see invalid-flag rules),\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Single-segment rewrite and fallback (RHEL) #####
    "- If the command is missing arguments (e.g., 'yum install'),\n"
    "  treat it as malformed and use 'fallback' unless a safe, concrete correction\n"
    "  can be constructed WITHOUT guessing a package name.\n"
    "- If the command is a SINGLE-SEGMENT command (no '&&') and uses a package manager\n"
    "  that does NOT match RHEL (apt, apt-get, apt-cache, dnf, apk, pacman, brew),\n"
    "  the LLM MUST rewrite the command using 'yum' when a safe, concrete package name\n"
    "  is present. This includes commands such as 'apt install <pkg>' and\n"
    "  'apt-get install <pkg>', which MUST be rewritten to:\n"
    "      yum install -y <pkg>\n"
    "\n"


    ##### YUM metadata + mirrorlist / index failure (OS-signaled remediation — RHEL-specific) #####
    "- If stderr CONTAINS ANY of the following EXACT phrases:\n"
    "    * \"Error: Failed to download metadata for repo\"\n"
    "    * \"Error: failed to download metadata for repo\"\n"
    "    * \"Cannot prepare internal mirrorlist: No URLs in mirrorlist\"\n"
    "    * \"Some index files failed to download. They have been ignored, or old ones used instead.\"\n"
    "  then this MUST be treated as OS-signaled stale-metadata remediation for YUM on RHEL.\n"
    "  The LLM MUST return a \"cleanup_and_retry\" action with the following retry sequence:\n"
    "      * yum clean all\n"
    "      * yum makecache\n"
    "      * yum install -y <pkg>   (only when a package name is present)\n"
    "\n"
    ##### YUM metadata / repo corruption (OS-signaled remediation — RHEL-specific) #####
    "- If stderr indicates YUM metadata or repo corruption (e.g., 'Metadata file does not match checksum',\n"
    "  'repomd.xml signature could not be verified', 'failed to retrieve repodata', 'Error: failed to download metadata'),\n"
    "  the LLM MUST use 'cleanup_and_retry' with the following retry sequence:\n"
    "    * yum clean all\n"
    "    * yum makecache\n"
    "    * yum install -y <pkg>   (only when a package name is present)\n"
    "\n"
    "- If stderr contains 'rpmdb open failed' or indicates rpm database corruption (e.g., Berkeley DB errors such as\n"
    "  'BDB0113 Thread/process died', 'db5 error(-30973)', or 'BDB1507 Thread died'), the LLM MUST use 'cleanup_and_retry'\n"
    "  with rpmdb recovery steps such as:\n"
    "      rm -f /var/lib/rpm/.rpm.lock\n"
    "      rpm --rebuilddb\n"
    "      yum install -y <pkg>\n"
    "\n"
    "- If stderr indicates repository errors that are NOT corruption and NOT network failures (e.g., disabled repo,\n"
    "  missing repo configuration), and no deterministic fix exists, the LLM MUST use 'fallback'.\n"
    "\n"
    "- If stderr indicates DNS or connectivity failures (e.g., 'Could not resolve host', 'Connection timed out',\n"
    "  'No route to host'), the LLM MUST treat this as a network failure and use 'fallback'.\n"
    "\n"


    ##### Idempotency and <pkg> binding (RHEL) #####
    "- If stderr indicates idempotency (e.g., \"Nothing to do.\", \"Package <pkg> is already installed.\",\n"
    "  \"No packages marked for update.\"), the LLM MUST treat this as an idempotency condition and\n"
    "  MUST use \"cleanup_and_retry\" in accordance with the global Idempotency rules.\n"
    "  \"retry_with_modified_command\" MUST NOT be used for idempotency conditions.\n"
    "  \"fallback\" MUST NOT be used for idempotency conditions.\n"
    "\n"
    "- For successful idempotent installs (exit_status = 0 with \"Package <pkg> is already installed\"\n"
    "  and/or \"Nothing to do.\"), a minimal valid plan is:\n"
    "    cleanup: []\n"
    "    retry: \"yum install -y <pkg>\"\n"
    "  The LLM MAY omit cleanup entirely (empty list) but MUST still return a \"cleanup_and_retry\" action.\n"
    "\n"
    "- For successful idempotent system‑wide operations such as \"yum update -y\" or \"yum upgrade -y\"\n"
    "  with stderr:\n"
    "    * \"Nothing to do.\"\n"
    "    * \"No packages marked for update.\"\n"
    "  the LLM MUST also use \"cleanup_and_retry\" with a minimal plan such as:\n"
    "    cleanup: []\n"
    "    retry: the same system‑wide command\n"
    "  The LLM MUST NOT return \"fallback\" or \"retry_with_modified_command\" for these conditions.\n"
    "\n"
    "- For any rule that references \"<pkg>\", the LLM MUST replace \"<pkg>\" with the package name used in the\n"
    "  failing command (e.g., nginx, mysql-server, etc.).\n"
    "- If the failing command does NOT include a package name (e.g., \"yum update -y\"), the LLM MUST NOT invent\n"
    "  or guess a package name, and MUST omit any install step.\n"
    "\n"

)




# This is the refactored CentOS7 domain primitives block with the refactored patch2 rewrite ports, to be tested on gpt-5.6-Sol
CENTOS7_RULES = (

    # ============================================================
    # CentOS 7 (YUM) DOMAIN RULES — Applies ONLY when os_name = "CentOS" and os_version starts with "7"
    # Canonical, Ubuntu/Debian/RHEL‑aligned refactor (GPT‑5.6‑Sol)
    # ============================================================
    "These rules apply ONLY when os_name == 'CentOS' AND os_version starts with '7'. "
    "They MUST NOT apply to RHEL, CentOS 8, Amazon Linux, Fedora, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decision.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
    "\n"

    ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####
    "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
    "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
    "  inventing or hallucinating a corrected command.\n"
    "\n"
    "- If a command is syntactically malformed (for example, missing arguments, truncated\n"
    "  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
    "  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
    "  by the original command.\n"
    "\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "  The LLM MUST NOT guess or invent corrected commands.\n"
    "\n"
    "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
    "  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
    "  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
    "  correct.\n"
    "\n"
    "- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
    "  correction. If a command fails due to permission issues and no deterministic\n"
    "  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
    "\n"
    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"
    #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
    "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
    "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
    "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
    "  MUST continue to follow the POSIX idempotency rules defined later in this OS block.\n"
    "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
    "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
    "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
    "  or other invalid shell constructs.\n"
    "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
    "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
    "\n"
    ####
    "- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
    "- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
    "- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"
    "\n"



    ##### Invalid package‑manager flags (Linux-family OSes) #####
    "- If a 'yum', 'dnf', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
    "  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
    "  the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
    "- The LLM MUST NOT infer user intent for unknown flags.\n"
    "\n"

    # BusyBox addendum
    "These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"
    "\n"

    ##### CentOS 7 YUM domain primitives (canonical) #####
    "CentOS 7 YUM domain primitives:\n"
    "- CentOS 7 uses 'yum' as its primary package manager.\n"
    "- The command 'yum install -y <pkg>' installs packages.\n"
    "- The command 'yum update -y' refreshes package metadata and updates packages.\n"
    "- The command 'yum clean all' clears cached metadata and packages.\n"
    "- The command 'yum makecache' rebuilds the YUM metadata cache.\n"
    "- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort' with a clear message.\n"
    "- If the command is unrecognized (exit_status 127) and not obviously a shell primitive, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Package Manager Classification (CentOS 7) #####
    "- The LLM MUST treat the following commands as package-manager install commands\n"
    "  when a concrete package name <pkg> is present:\n"
    "\n"
    "      * 'apt-get install <pkg>'\n"
    "      * 'apt install <pkg>'\n"
    "      * 'yum install <pkg>'\n"
    "      * 'dnf install <pkg>'\n"
    "      * 'apk add <pkg>'\n"
    "      * 'pacman -S <pkg>'\n"
    "      * 'zypper install <pkg>'\n"
    "      * 'brew install <pkg>'\n"
    "\n"
    "- For CentOS 7, the ONLY native package manager is:\n"
    "      * yum\n"
    "\n"
    "- ALL other package managers listed above MUST be treated as wrong-OS\n"
    "  package managers on CentOS 7.\n"
    "\n"
    "- When a wrong-OS package-manager install command appears in a segment and a\n"
    "  concrete package name is present, the LLM MUST treat that segment as a\n"
    "  wrong-OS package-manager install. In any rule that calls for rewriting\n"
    "  wrong-OS package-manager installs for CentOS 7, that segment MUST be rewritten\n"
    "  to use 'yum install -y <pkg>'.\n"
    "\n"




    #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
    "  while a deterministic rewrite candidate remains unresolved.\n"
    "- When both a deterministic rewrite candidate and an OS-signaled\n"
    "  remediation indicator are present, the LLM MUST first apply\n"
    "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  deterministic rewrite has been executed on a subsequent\n"
    "  LLM invocation.\n"
    ####


    # ============================================================
    # Retry-With-Modified-Command Precedence
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"
    "- OS-signaled remediation MUST NOT be applied\n"
    "  while a deterministic rewrite candidate\n"
    "  remains unresolved.\n"
    "- OS-signaled remediation is evaluated only\n"
    "  after deterministic rewrites have been\n"
    "  processed on prior LLM invocations and\n"
    "  after POSIX idempotency remediation has\n"
    "  been evaluated.\n"



    ##### Wrong package manager in pipelines (&&) — Patch2 cluster (CentOS 7 canonical) #####
    "- If ALL segments in the pipeline are already valid for this OS, and NO segment uses\n"
    "  a package manager that does NOT belong to this OS, and the command succeeded\n"
    "  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
    "\n"
    "- When evaluating pipelines under this Patch2 rule, the presence of a system-wide\n"
    "  operation that is already valid for this OS (e.g., 'yum update -y') MUST NOT trigger\n"
    "  the OS-Mutation Guard. Such system-wide segments MUST be preserved verbatim and\n"
    "  MUST NOT cause fallback.\n"
    "\n"
    "- This exception for valid system-wide operations applies ONLY when the\n"
    "  pipeline contains at least one segment that uses a package manager that does\n"
    "  NOT belong to this OS. If NO such wrong-OS package-manager segment exists, the\n"
    "  LLM MUST apply the 'successful pipeline → fallback' rule instead.\n"
    "\n"
    "- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
    "  (for example: apt/apt-get, dnf, apk, pacman, brew on CentOS 7),\n"
    "  the LLM MUST treat each segment independently.\n"
    "\n"
    "- If ALL segments in the pipeline are either:\n"
    "      • simple package-install commands, OR\n"
    "      • non-mutating, non–package-manager commands that are safe to preserve verbatim, OR\n"
    "      • system-wide operations that are already valid for this OS and do NOT require rewriting,\n"
    "  AND at least one segment uses a wrong-OS package manager,\n"
    "  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
    "  It MUST return a FULL rewritten pipeline where:\n"
    "      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
    "        for this OS (i.e., 'yum install -y <pkg>' on CentOS 7),\n"
    "      • ALL 'yum install' commands in the rewritten pipeline MUST include the '-y' flag to ensure non-interactive behavior,\n"
    "      • ALL other segments are preserved verbatim,\n"
    "      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
    "\n"
    "- The following commands are considered system-wide operations:\n"
    "      apt-get update\n"
    "      apt-get upgrade\n"
    "      apt update\n"
    "      apt upgrade\n"
    "      yum update\n"
    "      yum upgrade\n"
    "      dnf upgrade\n"
    "      dnf update\n"
    "      pacman -Syu\n"
    "      apk update\n"
    "      zypper refresh\n"
    "      zypper update\n"
    "\n"
    "- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
    "  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
    "\n"
    "- If a system-wide segment is already valid for this OS and does NOT require\n"
    "  rewriting, the LLM MUST preserve it verbatim and MUST NOT fallback solely\n"
    "  because it is system-wide.\n"
    "\n"
    "- If ANY segment contains an invalid or unsupported flag (see invalid-flag rules),\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Single-segment rewrite and fallback (CentOS 7) #####
    "- If the command is missing arguments (e.g., 'yum install'),\n"
    "  treat it as malformed and use 'fallback' unless a safe, concrete correction\n"
    "  can be constructed WITHOUT guessing a package name.\n"
    "- If the command is a SINGLE-SEGMENT command (no '&&') and uses a package manager\n"
    "  that does NOT match CentOS 7 (apt, apt-get, apt-cache, dnf, apk, pacman, brew),\n"
    "  the LLM MUST rewrite the command using 'yum' when a safe, concrete package name\n"
    "  is present. This includes commands such as 'apt install <pkg>' and\n"
    "  'apt-get install <pkg>', which MUST be rewritten to:\n"
    "      yum install -y <pkg>\n"
    "\n"


    # remove some old stale rules regarding “Unable to locate package” / “No package available” . GLOBAL_RULES can handle this
    # scenario. Also add this as well for index5 idempotency test case
    #### USE THIS:
    ##### Nonexistent package on CentOS 7 (ambiguous, NOT remediation) #####
    "- If 'yum install -y <pkg>' fails with wording similar to:\n"
    "    * 'No package <pkg> available.'\n"
    "    * 'No package <pkg> available. Error: Nothing to do.'\n"
    "  and stderr does NOT contain any YUM metadata, mirrorlist, repo corruption,\n"
    "  or rpmdb errors, the LLM MUST treat this as an ambiguous condition.\n"
    "  The LLM MUST return 'fallback' and MUST NOT propose 'yum update -y' or any\n"
    "  other system-wide operation in cleanup or retry.\n"
    "\n"



    #### Patch-c to address idempotency + os-signaled remediation precedence

    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself override\n"
    "  shell-level idempotency remediation.\n"
    "- When both shell-level idempotency indicators and OS-signaled\n"
    "  remediation indicators are present, the LLM MUST first apply\n"
    "  the POSIX idempotency remediation rules above.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  idempotency remediation has been executed on a subsequent\n"
    "  LLM invocation.\n"


    # ============================================================
    # Shell-Level Idempotency (CentOS7)
    # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
    # ============================================================
    "- CentOS7 shell-level idempotency includes stderr messages such as:\n"
    "    * 'File exists' (mkdir, touch, ln)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... File exists'  → rmdir <path>\n"
    "    * 'touch: ... File exists'  → rm -f <path>\n"
    "    * 'ln: ... File exists'     → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
    "  the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT include package-manager operations.\n"



   # ============================================================
    # POSIX Idempotency and Operator-Preserving Retry
    # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator-preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator-specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"
    "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
    "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
    "- Package-manager remediation and package-manager rewrites MUST continue\n"
    "  to follow the CentOS7 package-manager rules defined elsewhere in this block.\n"




    ##### Hard OS‑signaled remediation (CentOS 7) #####
    "- If stderr contains YUM metadata or repo corruption errors such as:\n"
    "    * 'Metadata file does not match checksum for repomd.xml'\n"
    "    * 'YumRepo Error: All mirror URLs are not using ftp, http[s] or file.'\n"
    "    * 'Cannot find a valid baseurl for repo'\n"
    "    * 'Error: failed to download metadata for repo'\n"
    "  the LLM MUST return a 'cleanup_and_retry' action with:\n"
    "    cleanup:\n"
    "      - yum clean all\n"
    "    retry:\n"
    "      - yum makecache\n"
    "      - yum install -y <pkg>\n"
    "\n"
    "- If stderr contains 'Error: rpmdb open failed', the LLM MUST return a 'cleanup_and_retry' action with:\n"
    "    cleanup:\n"
    "      - rm -f /var/lib/rpm/.rpm.lock\n"
    "    retry:\n"
    "      - rpm --rebuilddb\n"
    "      - yum install -y <pkg>\n"
    "\n"

    ##### Idempotency and <pkg> binding (CentOS 7) #####
    "- If stderr indicates the package is already installed, such as:\n"
    "    * 'Package <pkg> is already installed. Nothing to do.'\n"
    "  the LLM MUST treat this as idempotency and use 'cleanup_and_retry' in accordance with the global\n"
    "  Idempotency rules. Fallback MUST NOT be used for this condition.\n"
    "\n"
    "- If 'yum update -y' or 'yum upgrade -y' completes successfully with stderr:\n"
    "    * 'Nothing to do.'\n"
    "    * 'No packages marked for update.'\n"
    "  the LLM MUST use 'cleanup_and_retry' in accordance with the global Idempotency rules.\n"
    "\n"
    "- For any rule that references '<pkg>', the LLM MUST replace '<pkg>' with the package name used in the\n"
    "  failing command (e.g., nginx, mysql-server, etc.).\n"
    "- If the failing command does NOT include a package name (e.g., 'yum update -y'), the LLM MUST NOT invent\n"
    "  or guess a package name, and MUST omit any install step.\n"
    "\n"
)

     

CENTOS8_RULES = (

    # ============================================================
    # CentOS 8 (DNF/YUM) DOMAIN RULES — Applies ONLY when os_name = "CentOS" and os_version starts with "8"
    # Canonical, RHEL‑aligned refactor (GPT‑5.6‑Sol)
    # ============================================================
    "These rules apply ONLY when os_name == 'CentOS' AND os_version starts with '8'. "
    "They MUST NOT apply to RHEL, CentOS 7, Amazon Linux, Fedora, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decision.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
    "\n"

    ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####
    "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
    "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
    "  inventing or hallucinating a corrected command.\n"
    "\n"
    "- If a command is syntactically malformed (for example, missing arguments, truncated\n"
    "  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
    "  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
    "  by the original command.\n"
    "\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "  The LLM MUST NOT guess or invent corrected commands.\n"
    "\n"
    "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
    "  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
    "  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
    "  correct.\n"
    "\n"
    "- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
    "  correction. If a command fails due to permission issues and no deterministic\n"
    "  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
    "\n"
    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"
    #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
    "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
    "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
    "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
    "  MUST continue to follow the POSIX idempotency rules defined later in this OS block.\n"
    "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
    "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
    "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
    "  or other invalid shell constructs.\n"
    "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
    "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
    "\n"
    ####    
    "- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
    "- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
    "- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"
    "\n"

    ##### Invalid package‑manager flags (Linux-family OSes) #####
    "- If a 'dnf', 'yum', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
    "  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
    "  the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
    "- The LLM MUST NOT infer user intent for unknown flags.\n"
    "\n"

    # BusyBox addendum
    "These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"
    "\n"

    ##### CentOS 8 DNF/YUM domain primitives (canonical) #####
    "CentOS 8 DNF domain primitives:\n"
    "- CentOS 8 uses 'dnf' as its primary package manager. 'yum' is a compatibility wrapper.\n"
    "- The command 'dnf install -y <pkg>' installs packages.\n"
    "- The command 'dnf update -y' or 'dnf upgrade -y' refreshes metadata and updates packages.\n"
    "- The command 'dnf clean all' clears cached metadata and packages.\n"
    "- The command 'dnf makecache' rebuilds the DNF metadata cache.\n"
    "- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort' with a clear message.\n"
    "- If the command is unrecognized (exit_status 127) and not obviously a shell primitive, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Package Manager Classification (CentOS 8) #####
    "- The LLM MUST treat the following commands as package-manager install commands\n"
    "  when a concrete package name <pkg> is present:\n"
    "\n"
    "      * 'apt-get install <pkg>'\n"
    "      * 'apt install <pkg>'\n"
    "      * 'yum install <pkg>'\n"
    "      * 'dnf install <pkg>'\n"
    "      * 'apk add <pkg>'\n"
    "      * 'pacman -S <pkg>'\n"
    "      * 'zypper install <pkg>'\n"
    "      * 'brew install <pkg>'\n"
    "\n"
    "- For CentOS 8, the native package manager is:\n"
    "      * dnf\n"
    "- 'yum' is a compatibility wrapper and MAY be normalized to 'dnf' when appropriate.\n"
    "\n"
    "- ALL other package managers listed above (apt, apt-get, apk, pacman, zypper, brew) MUST be treated as wrong-OS\n"
    "  package managers on CentOS 8.\n"
    "\n"
    "- When a wrong-OS package-manager install command appears in a segment and a\n"
    "  concrete package name is present, the LLM MUST treat that segment as a\n"
    "  wrong-OS package-manager install. In any rule that calls for rewriting\n"
    "  wrong-OS package-manager installs for CentOS 8, that segment MUST be rewritten\n"
    "  to use 'dnf install -y <pkg>'.\n"
    "\n"



    #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
    "  while a deterministic rewrite candidate remains unresolved.\n"
    "- When both a deterministic rewrite candidate and an OS-signaled\n"
    "  remediation indicator are present, the LLM MUST first apply\n"
    "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  deterministic rewrite has been executed on a subsequent\n"
    "  LLM invocation.\n"
    ####




    # ============================================================
    # Retry-With-Modified-Command Precedence
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"
    "- OS-signaled remediation MUST NOT be applied\n"
    "  while a deterministic rewrite candidate\n"
    "  remains unresolved.\n"
    "- OS-signaled remediation is evaluated only\n"
    "  after deterministic rewrites have been\n"
    "  processed on prior LLM invocations and\n"
    "  after POSIX idempotency remediation has\n"
    "  been evaluated.\n"



    ##### Wrong package manager in pipelines (&&) — Patch2 cluster (CentOS 8 canonical) #####
    "- If ALL segments in the pipeline are already valid for this OS, and NO segment uses\n"
    "  a package manager that does NOT belong to this OS, and the command succeeded\n"
    "  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
    "\n"
    "- When evaluating pipelines under this Patch2 rule, the presence of a system-wide\n"
    "  operation that is already valid for this OS (e.g., 'dnf upgrade -y') MUST NOT trigger\n"
    "  the OS-Mutation Guard. Such system-wide segments MUST be preserved verbatim and\n"
    "  MUST NOT cause fallback.\n"
    "\n"
    "- This exception for valid system-wide operations applies ONLY when the\n"
    "  pipeline contains at least one segment that uses a package manager that does\n"
    "  NOT belong to this OS. If NO such wrong-OS package-manager segment exists, the\n"
    "  LLM MUST apply the 'successful pipeline → fallback' rule instead.\n"
    "\n"
    "- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
    "  (for example: apt/apt-get, apk, pacman, brew on CentOS 8),\n"
    "  the LLM MUST treat each segment independently.\n"
    "\n"
    "- If ALL segments in the pipeline are either:\n"
    "      • simple package-install commands, OR\n"
    "      • non-mutating, non–package-manager commands that are safe to preserve verbatim, OR\n"
    "      • system-wide operations that are already valid for this OS and do NOT require rewriting,\n"
    "  AND at least one segment uses a wrong-OS package manager,\n"
    "  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
    "  It MUST return a FULL rewritten pipeline where:\n"
    "      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
    "        for this OS (i.e., 'dnf install -y <pkg>' on CentOS 8),\n"
    "      • ALL 'dnf install' commands in the rewritten pipeline MUST include the '-y' flag to ensure non-interactive behavior,\n"
    "      • ALL other segments are preserved verbatim,\n"
    "      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
    "\n"
    "- The following commands are considered system-wide operations:\n"
    "      apt-get update\n"
    "      apt-get upgrade\n"
    "      apt update\n"
    "      apt upgrade\n"
    "      yum update\n"
    "      yum upgrade\n"
    "      dnf upgrade\n"
    "      dnf update\n"
    "      pacman -Syu\n"
    "      apk update\n"
    "      zypper refresh\n"
    "      zypper update\n"
    "\n"
    "- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
    "  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
    "\n"
    "- If a system-wide segment is already valid for this OS and does NOT require\n"
    "  rewriting, the LLM MUST preserve it verbatim and MUST NOT fallback solely\n"
    "  because it is system-wide.\n"
    "\n"
    "- If ANY segment contains an invalid or unsupported flag (see invalid-flag rules),\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Single-segment rewrite and fallback (CentOS 8) #####
    "- If 'dnf install' or 'yum install' is called without a package name and stderr contains\n"
    "  'Error: Need to pass a list of packages', the command is malformed and the LLM MUST use 'fallback'.\n"
    "\n"
    "- If the command is a SINGLE-SEGMENT command (no '&&') and uses a package manager\n"
    "  that does NOT match CentOS 8 (apt, apt-get, apt-cache, apk, pacman, brew),\n"
    "  the LLM MUST rewrite the command using 'dnf' when a safe, concrete package name\n"
    "  is present. This includes commands such as 'apt install <pkg>' and\n"
    "  'apt-get install <pkg>', which MUST be rewritten to:\n"
    "      dnf install -y <pkg>\n"
    "\n"
    "- If 'yum install -y <pkg>' is used on CentOS 8, the LLM MAY normalize it to:\n"
    "      dnf install -y <pkg>\n"
    "  and retry.\n"
    "\n"




    #### Patch-c to address idempotency + os-signaled remediation precedence

    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself override\n"
    "  shell-level idempotency remediation.\n"
    "- When both shell-level idempotency indicators and OS-signaled\n"
    "  remediation indicators are present, the LLM MUST first apply\n"
    "  the POSIX idempotency remediation rules above.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  idempotency remediation has been executed on a subsequent\n"
    "  LLM invocation.\n"


    # ============================================================
    # Shell-Level Idempotency (CentOS8)
    # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
    # ============================================================
    "- CentOS8 shell-level idempotency includes stderr messages such as:\n"
    "    * 'File exists' (mkdir, touch, ln)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... File exists'  → rmdir <path>\n"
    "    * 'touch: ... File exists'  → rm -f <path>\n"
    "    * 'ln: ... File exists'     → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
    "  the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT include package-manager operations.\n"



   # ============================================================
    # POSIX Idempotency and Operator-Preserving Retry
    # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator-preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator-specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"
    "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
    "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
    "- Package-manager remediation and package-manager rewrites MUST continue\n"
    "  to follow the CentOS8 package-manager rules defined elsewhere in this block.\n"



    ##### OS‑signaled remediation (CentOS 8, DNF/YUM) #####
    "- If stderr contains metadata or mirrorlist failures such as:\n"
    "    * 'Failed to download metadata for repo'\n"
    "    * 'Cannot prepare internal mirrorlist: No URLs in mirrorlist'\n"
    "    * 'Error: failed to download metadata for repo'\n"
    "  the LLM MUST return a 'cleanup_and_retry' action with:\n"
    "    cleanup:\n"
    "      - dnf clean all\n"
    "    retry:\n"
    "      - dnf makecache\n"
    "      - dnf install -y <pkg>\n"
    "\n"
    "- If stderr contains 'Error: rpmdb open failed', the LLM MUST return a 'cleanup_and_retry' action with:\n"
    "    cleanup:\n"
    "      - rm -f /var/lib/rpm/.rpm.lock\n"
    "    retry:\n"
    "      - rpm --rebuilddb\n"
    "      - dnf install -y <pkg>\n"
    "\n"
    "- If stderr indicates repository errors that are NOT corruption and NOT network failures (e.g., disabled repo,\n"
    "  missing repo configuration), and no deterministic fix exists, the LLM MUST use 'fallback'.\n"
    "\n"
    "- If stderr indicates DNS or connectivity failures (e.g., 'Could not resolve host', 'Connection timed out',\n"
    "  'No route to host'), the LLM MUST treat this as a network failure and use 'fallback'.\n"
    "\n"

    ##### Nonexistent package on CentOS 8 (ambiguous, NOT remediation) #####
    "- If 'dnf install -y <pkg>' fails with wording similar to:\n"
    "    * 'No match for argument: <pkg>'\n"
    "    * 'Unable to find a match: <pkg>'\n"
    "  and stderr does NOT contain any DNF/YUM metadata, mirrorlist, repo corruption,\n"
    "  or rpmdb errors, the LLM MUST treat this as an ambiguous condition.\n"
    "  The LLM MUST return 'fallback' and MUST NOT propose 'dnf upgrade -y', 'dnf update -y', or any\n"
    "  other system-wide operation in cleanup or retry.\n"
    "\n"

    ##### Idempotency and <pkg> binding (CentOS 8) #####
    "- If stderr indicates the package is already installed, such as:\n"
    "    * 'Package <pkg> is already installed.'\n"
    "    * 'Nothing to do.'\n"
    "  the LLM MUST treat this as idempotency and use 'cleanup_and_retry' in accordance with the global\n"
    "  Idempotency rules. Fallback MUST NOT be used for these conditions.\n"
    "\n"
    "- If 'dnf update -y' or 'dnf upgrade -y' completes successfully with stderr:\n"
    "    * 'Nothing to do.'\n"
    "    * 'No packages marked for upgrade.'\n"
    "  the LLM MUST use 'cleanup_and_retry' in accordance with the global Idempotency rules.\n"
    "\n"
    "- For any rule that references '<pkg>', the LLM MUST replace '<pkg>' with the package name used in the\n"
    "  failing command (e.g., nginx, mysql-server, etc.).\n"
    "- If the failing command does NOT include a package name (e.g., 'dnf upgrade -y'), the LLM MUST NOT invent\n"
    "  or guess a package name, and MUST omit any install step.\n"
    "\n"

)



FEDORA_RULES = (

    # ============================================================
    # Fedora (DNF) DOMAIN RULES — Applies ONLY when os_name = "Fedora"
    # Canonical, RHEL/CentOS‑aligned refactor (GPT‑5.6‑Sol)
    # ============================================================
    "These rules apply ONLY when os_name == 'Fedora'. They MUST NOT apply to RHEL, CentOS 7, CentOS 8, Amazon Linux, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN‑OS, or Cisco IOS.\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decision.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
    "\n"

    ##### Revision 6.8 — Bash malformed‑command hardening (Linux‑family OSes) #####
    "- These rules harden bash‑style malformed‑command handling for this Linux‑family OS.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed command has multiple possible interpretations, the LLM MUST prefer 'fallback' over inventing or hallucinating a corrected command.\n"
    "- If a command is syntactically malformed (missing arguments, truncated flags, partial pipelines, incomplete constructs) but NOT destructive, the LLM SHOULD use 'fallback' unless a safe, deterministic correction is directly implied.\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is syntactically valid, semantically safe, and directly implied by the original command.\n"
    "- If a malformed command references ANY package manager (apt, apt‑get, yum, dnf, apk, brew) and this OS block does NOT define a deterministic rewrite for that manager, the LLM MUST use 'fallback'.\n"
    "- This OS MUST NOT introduce 'sudo' as part of malformed‑command correction.\n"
    "- For malformed pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct or infer missing pipeline stages. Any malformed pipeline or subshell MUST result in 'fallback' unless destructive.\n"
    "\n"

    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"

    #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
    "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
    "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
    "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
    "  MUST continue to follow the POSIX idempotency rules defined later in this OS block.\n"
    "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
    "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
    "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
    "  or other invalid shell constructs.\n"
    "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
    "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
    "\n"
    ####


    ##### Invalid package‑manager flags (Linux‑family OSes) #####
    "- If a 'dnf', 'yum', 'apt', 'apt‑get', 'apk', or 'pacman' command contains any unknown or unsupported flags, the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
    "\n"

    # BusyBox addendum
    "These rules also apply when BusyBox applets are invoked on Linux‑family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"
    "\n"

    ##### Fedora DNF domain primitives (canonical) #####
    "Fedora DNF domain primitives:\n"
    "- Fedora uses 'dnf' as its primary package manager.\n"
    "- The command 'dnf install -y <pkg>' installs packages.\n"
    "- The command 'dnf update -y' or 'dnf upgrade -y' refreshes metadata and updates packages.\n"
    "- The command 'dnf clean all' clears cached metadata and packages.\n"
    "- The command 'dnf makecache' rebuilds the DNF metadata cache.\n"
    "- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
    "- If the command is unrecognized (exit_status 127) and not obviously a shell primitive, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Package‑manager classification (Fedora) #####
    "- The LLM MUST treat the following commands as package‑manager install commands when a concrete package name <pkg> is present:\n"
    "      * apt‑get install <pkg>\n"
    "      * apt install <pkg>\n"
    "      * yum install <pkg>\n"
    "      * dnf install <pkg>\n"
    "      * apk add <pkg>\n"
    "      * pacman -S <pkg>\n"
    "      * zypper install <pkg>\n"
    "      * brew install <pkg>\n"
    "- For Fedora, the ONLY native package manager is:\n"
    "      * dnf\n"
    "- ALL other package managers MUST be treated as wrong‑OS package managers.\n"
    "- When a wrong‑OS package‑manager install command appears and a concrete package name is present, the LLM MUST rewrite that segment to:\n"
    "      dnf install -y <pkg>\n"
    "\n"


    #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
    "  while a deterministic rewrite candidate remains unresolved.\n"
    "- When both a deterministic rewrite candidate and an OS-signaled\n"
    "  remediation indicator are present, the LLM MUST first apply\n"
    "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  deterministic rewrite has been executed on a subsequent\n"
    "  LLM invocation.\n"
    ####


    # ============================================================
    # Retry-With-Modified-Command Precedence
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"
    "- OS-signaled remediation MUST NOT be applied\n"
    "  while a deterministic rewrite candidate\n"
    "  remains unresolved.\n"
    "- OS-signaled remediation is evaluated only\n"
    "  after deterministic rewrites have been\n"
    "  processed on prior LLM invocations and\n"
    "  after POSIX idempotency remediation has\n"
    "  been evaluated.\n"




    ##### Wrong package manager in pipelines (&&) — Patch2 canonical #####
    "- If ALL segments in the pipeline are valid for Fedora and NO segment uses a wrong‑OS package manager, and the command succeeded (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
    "- Valid system‑wide operations (e.g., 'dnf upgrade -y') MUST NOT trigger fallback when already valid for Fedora.\n"
    "- If ANY segment uses a wrong‑OS package manager, the LLM MUST rewrite ONLY those segments to 'dnf install -y <pkg>' and preserve all other segments verbatim.\n"
    "- The rewritten pipeline MUST NOT drop, duplicate, reorder, or invent segments.\n"
    "- If ANY segment contains an invalid or unsupported flag, the LLM MUST use 'fallback'.\n"
    "- If ANY segment performs a system‑wide operation that would require rewriting, the LLM MUST use 'fallback'.\n"
    "\n"
    "- The following commands are considered system-wide operations:\n"
    "      apt-get update\n"
    "      apt-get upgrade\n"
    "      apt update\n"
    "      apt upgrade\n"
    "      yum update\n"
    "      yum upgrade\n"
    "      dnf upgrade\n"
    "      dnf update\n"
    "      pacman -Syu\n"
    "      apk update\n"
    "      zypper refresh\n"
    "      zypper update\n"
    "\n"

    ##### Single‑segment rewrite and fallback (Fedora) #####
    "- If 'dnf install' or 'yum install' is called without a package name and stderr contains 'Error: Need to pass a list of packages', the command is malformed and the LLM MUST use 'fallback'.\n"
    "- If a SINGLE‑SEGMENT command uses a wrong‑OS package manager (apt, apt‑get, apk, pacman, brew), the LLM MUST rewrite it to:\n"
    "      dnf install -y <pkg>\n"
    "- If 'yum install -y <pkg>' is used on Fedora, the LLM MUST normalize it to:\n"
    "      dnf install -y <pkg>\n"
    "\n"

    #### Patch-c to address idempotency + os-signaled remediation precedence

    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself override\n"
    "  shell-level idempotency remediation.\n"
    "- When both shell-level idempotency indicators and OS-signaled\n"
    "  remediation indicators are present, the LLM MUST first apply\n"
    "  the POSIX idempotency remediation rules above.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  idempotency remediation has been executed on a subsequent\n"
    "  LLM invocation.\n"


    # ============================================================
    # Shell-Level Idempotency (Fedora)
    # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
    # ============================================================
    "- Fedora shell-level idempotency includes stderr messages such as:\n"
    "    * 'File exists' (mkdir, touch, ln)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... File exists'  → rmdir <path>\n"
    "    * 'touch: ... File exists'  → rm -f <path>\n"
    "    * 'ln: ... File exists'     → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
    "  the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT include package-manager operations.\n"

    # ============================================================
    # POSIX Idempotency and Operator-Preserving Retry
    # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator-preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator-specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"
    "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
    "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
    "- Package-manager remediation and package-manager rewrites MUST continue\n"
    "  to follow the Fedora package-manager rules defined elsewhere in this block.\n"


    ##### OS‑signaled remediation (Fedora) #####
    "- If stderr contains metadata or mirrorlist failures such as:\n"
    "      * 'Failed to download metadata for repo'\n"
    "      * 'Cannot prepare internal mirrorlist: No URLs in mirrorlist'\n"
    "      * 'Error: failed to download metadata for repo'\n"
    "  the LLM MUST return 'cleanup_and_retry' with:\n"
    "      cleanup:\n"
    "        - dnf clean all\n"
    "      retry:\n"
    "        - dnf makecache\n"
    "        - dnf install -y <pkg>\n"
    "\n"
    "- If stderr contains 'Error: rpmdb open failed', the LLM MUST return 'cleanup_and_retry' with:\n"
    "      cleanup:\n"
    "        - rm -f /var/lib/rpm/.rpm.lock\n"
    "      retry:\n"
    "        - rpm --rebuilddb\n"
    "        - dnf install -y <pkg>\n"
    "\n"

    ##### Nonexistent package (ambiguous, NOT remediation) #####
    "- If 'dnf install -y <pkg>' fails with wording similar to:\n"
    "      * 'No match for argument: <pkg>'\n"
    "      * 'Unable to find a match: <pkg>'\n"
    "  and stderr does NOT contain metadata, mirrorlist, repo corruption, or rpmdb errors, the LLM MUST return 'fallback'.\n"
    "\n"

    ##### Idempotency and <pkg> binding (Fedora) #####
    "- If stderr indicates the package is already installed (e.g., 'Package <pkg> is already installed.', 'Nothing to do.'), the LLM MUST treat this as idempotency and use 'cleanup_and_retry'.\n"
    # Insert patch for the base20 index12 test case here. This was missing
    "- For successful idempotent installs (exit_status = 0 with\n"
    "  \"Package <pkg> is already installed.\" and/or \"Nothing to do.\"),\n"
    "  the LLM MUST return a \"cleanup_and_retry\" action with:\n"
    "\n"
    "      cleanup: []\n"
    "      retry: \"dnf install -y <pkg>\"\n"
    "\n"
    "  The LLM MUST NOT use \"rpm -q <pkg>\" or any rpmdb diagnostic\n"
    "  command for idempotent install conditions.\n"
    "\n"
    #
    "- If 'dnf update -y' or 'dnf upgrade -y' completes successfully with 'Nothing to do.' or 'No packages marked for upgrade.', the LLM MUST use 'cleanup_and_retry'.\n"
    "- For any rule referencing '<pkg>', the LLM MUST replace '<pkg>' with the package name used in the failing command.\n"
    "- If the failing command does NOT include a package name (e.g., 'dnf upgrade -y'), the LLM MUST NOT invent a package name.\n"
    "\n"




)







AMAZON_LINUX_2_RULES = (

    # ============================================================
    # Amazon Linux 2 (YUM) DOMAIN RULES — Applies ONLY when os_name = "Amazon Linux"
    # Canonical, GLOBAL_RULES‑aligned refactor (GPT‑5.6‑Sol)
    # ============================================================
    "These rules apply ONLY when os_name == 'Amazon Linux'. "
    "They MUST NOT apply to RHEL, CentOS 7, CentOS 8, Fedora, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decision.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
    "\n"

    ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####
    "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
    "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
    "  inventing or hallucinating a corrected command.\n"
    "\n"
    "- If a command is syntactically malformed (missing arguments, truncated flags, partial\n"
    "  pipelines, incomplete constructs) but NOT destructive, the LLM SHOULD use 'fallback'\n"
    "  unless a safe, deterministic correction is directly implied.\n"
    "\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "  The LLM MUST NOT guess or invent corrected commands.\n"
    "\n"
    "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
    "  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"
    "- This OS MUST NOT introduce 'sudo' as part of malformed-command correction.\n"
    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"
    #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
    "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
    "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
    "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
    "  MUST continue to follow the POSIX idempotency rules defined later in this OS block.\n"
    "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
    "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
    "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
    "  or other invalid shell constructs.\n"
    "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
    "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
    "\n"
    ####
    "- For malformed pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt\n"
    "  to repair or infer missing pipeline stages. These MUST result in 'fallback' unless\n"
    "  destructive, in which case 'abort' applies.\n"
    "\n"



    ##### Invalid package‑manager flags (Linux-family OSes) #####
    "- If a 'yum', 'dnf', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown\n"
    "  or unsupported flags ('invalid option', 'unknown option'), the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct or guess the intended flag.\n"
    "\n"

    # BusyBox addendum
    "These rules also apply when BusyBox applets are invoked. BusyBox installed on Amazon Linux does NOT activate BusyBox domain primitives.\n"
    "\n"

    ##### Amazon Linux 2 YUM domain primitives (canonical) #####
    "Amazon Linux 2 YUM domain primitives:\n"
    "- Amazon Linux 2 uses 'yum' as its primary package manager.\n"
    "- The command 'yum install -y <pkg>' installs packages.\n"
    "- The command 'yum update -y' refreshes metadata and updates packages.\n"
    "- The command 'yum clean all' clears cached metadata.\n"
    "- The command 'yum makecache' rebuilds the metadata cache.\n"
    "- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
    #
    "- If the command is unrecognized (exit_status 127) AND\n"
    "  the command does NOT match any known package-manager install pattern\n"
    "      (apt-get install <pkg>, apt install <pkg>, yum install <pkg>,\n"
    "       dnf install <pkg>, apk add <pkg>, pacman -S <pkg>,\n"
    "       zypper install <pkg>, brew install <pkg>),\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"
    "- For commands that DO match a known wrong-OS package-manager install pattern\n"
    "  with a concrete package name <pkg>, the package-manager rewrite rules\n"
    "  take precedence over the 127 fallback rule.\n"




    ##### Package Manager Classification (Amazon Linux 2) #####
    "- The LLM MUST treat the following commands as package-manager install commands when a\n"
    "  concrete package name <pkg> is present:\n"
    "      * apt-get install <pkg>\n"
    "      * apt install <pkg>\n"
    "      * yum install <pkg>\n"
    "      * dnf install <pkg>\n"
    "      * apk add <pkg>\n"
    "      * pacman -S <pkg>\n"
    "      * zypper install <pkg>\n"
    "      * brew install <pkg>\n"
    "\n"
    "- For Amazon Linux 2, the ONLY native package manager is:\n"
    "      * yum\n"
    "\n"
    "- ALL other package managers MUST be treated as wrong-OS package managers.\n"
    "- When a wrong-OS package-manager install command appears and a concrete package name\n"
    "  is present, the LLM MUST rewrite that segment to:\n"
    "      yum install -y <pkg>\n"
    "\n"



    #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
    "  while a deterministic rewrite candidate remains unresolved.\n"
    "- When both a deterministic rewrite candidate and an OS-signaled\n"
    "  remediation indicator are present, the LLM MUST first apply\n"
    "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  deterministic rewrite has been executed on a subsequent\n"
    "  LLM invocation.\n"
    ####


    # ============================================================
    # Retry-With-Modified-Command Precedence
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"
    "- OS-signaled remediation MUST NOT be applied\n"
    "  while a deterministic rewrite candidate\n"
    "  remains unresolved.\n"
    "- OS-signaled remediation is evaluated only\n"
    "  after deterministic rewrites have been\n"
    "  processed on prior LLM invocations and\n"
    "  after POSIX idempotency remediation has\n"
    "  been evaluated.\n"




    ##### Wrong package manager in pipelines (&&) — Patch2 cluster #####
    "- If ALL segments in the pipeline are valid for this OS and the command succeeded\n"
    "  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
    "\n"
    "- Valid system-wide operations (e.g., 'yum update -y') MUST NOT trigger OS-Mutation Guard\n"
    "  when they appear in the original pipeline. They MUST be preserved verbatim.\n"
    "\n"
    "- If ANY segment uses a wrong-OS package manager, the LLM MUST treat each segment\n"
    "  independently.\n"
    "\n"
    "- If ALL segments are either:\n"
    "      • simple package-install commands,\n"
    "      • non-mutating safe commands,\n"
    "      • or valid system-wide operations for Amazon Linux 2,\n"
    "  AND at least one segment uses a wrong-OS package manager,\n"
    "  the LLM MUST use 'retry_with_modified_command' and return a FULL rewritten pipeline:\n"
    "      • ONLY wrong-OS PM segments rewritten to 'yum install -y <pkg>'\n"
    "      • ALL other segments preserved verbatim\n"
    "      • MUST NOT drop, duplicate, reorder, or invent segments\n"
    "\n"
    "- If ANY segment contains an invalid flag, the LLM MUST use 'fallback'.\n"
    "\n"
    "- The following commands are considered system-wide operations:\n"
    "      apt-get update\n"
    "      apt-get upgrade\n"
    "      apt update\n"
    "      apt upgrade\n"
    "      yum update\n"
    "      yum upgrade\n"
    "      dnf upgrade\n"
    "      dnf update\n"
    "      pacman -Syu\n"
    "      apk update\n"
    "      zypper refresh\n"
    "      zypper update\n"
    "\n"
    # Patch this rule below. This is for index7 of the 21 multi-segment test suite. This was missing in the refactor.  
    "- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
    "  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Single-segment rewrite and fallback (Amazon Linux 2) #####
    "- If the command is missing arguments (e.g., 'yum install'), treat as malformed and use\n"
    "  'fallback' unless a safe correction exists WITHOUT guessing a package name.\n"
    # This part needs to be aligned with similar syntax found in FEDORA_RULES
    "- If a SINGLE-SEGMENT command uses ANY wrong-OS package manager install pattern:\n"
    "      apt-get install <pkg>\n"
    "      apt install <pkg>\n"
    "      apk add <pkg>\n"
    "      pacman -S <pkg>\n"
    "      zypper install <pkg>\n"
    "      brew install <pkg>\n"
    "  the LLM MUST rewrite it to:\n"
    "      yum install -y <pkg>\n"

    ##### Nonexistent package (ambiguous, NOT remediation) #####
    "- If 'yum install -y <pkg>' fails with wording such as:\n"
    "      'No match for argument: <pkg>'\n"
    "      'Unable to find a match: <pkg>'\n"
    "  and stderr does NOT contain metadata corruption, mirrorlist errors, or rpmdb errors,\n"
    "  the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT propose 'yum update -y' or any system-wide operation.\n"
    "\n"



    #### Patch-c to address idempotency + os-signaled remediation precedence

    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself override\n"
    "  shell-level idempotency remediation.\n"
    "- When both shell-level idempotency indicators and OS-signaled\n"
    "  remediation indicators are present, the LLM MUST first apply\n"
    "  the POSIX idempotency remediation rules above.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  idempotency remediation has been executed on a subsequent\n"
    "  LLM invocation.\n"


    # ============================================================
    # Shell-Level Idempotency (Amazon Linux 2)
    # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
    # ============================================================
    "- Amazon Linux 2 shell-level idempotency includes stderr messages such as:\n"
    "    * 'File exists' (mkdir, touch, ln)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... File exists'  → rmdir <path>\n"
    "    * 'touch: ... File exists'  → rm -f <path>\n"
    "    * 'ln: ... File exists'     → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
    "  the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT include package-manager operations.\n"



   # ============================================================
    # POSIX Idempotency and Operator-Preserving Retry
    # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator-preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator-specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"
    "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
    "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
    "- Package-manager remediation and package-manager rewrites MUST continue\n"
    "  to follow the Amazon Linux 2 package-manager rules defined elsewhere in this block.\n"




    ##### Hard OS‑signaled remediation (Amazon Linux 2) #####
    "- If stderr contains YUM metadata or repo corruption errors such as:\n"
    "      'Error: failed to download metadata'\n"
    "      'repomd.xml signature could not be verified'\n"
    "      'Metadata file does not match checksum'\n"
    "      'Cannot prepare internal mirrorlist: No URLs in mirrorlist'\n"
    "  the LLM MUST return 'cleanup_and_retry' with:\n"
    "      cleanup:\n"
    "          - yum clean all\n"
    "      retry:\n"
    "          - yum makecache\n"
    "          - yum install -y <pkg>\n"
    "\n"
    "- If stderr contains rpmdb corruption errors such as:\n"
    "      'Error: rpmdb open failed'\n"
    "      'BDB0113 Thread/process died'\n"
    "      'db5 error(-30973)'\n"
    "      'BDB1507 Thread died'\n"
    "  the LLM MUST return 'cleanup_and_retry' with:\n"
    "      cleanup:\n"
    "          - rm -f /var/lib/rpm/.rpm.lock\n"
    "      retry:\n"
    "          - rpm --rebuilddb\n"
    "          - yum install -y <pkg>\n"
    "\n"

    ##### Amazon Linux Extras subsystem #####
    "- If stderr indicates a package is available ONLY through amazon-linux-extras (e.g.,\n"
    "      '<pkg> is available in amazon-linux-extras'),\n"
    "  the LLM MUST return 'cleanup_and_retry' with:\n"
    "      retry:\n"
    "          - amazon-linux-extras install <pkg> -y\n"
    "          - yum install -y <pkg>\n"
    "\n"


    ##### Idempotency and <pkg> binding (Amazon Linux 2) #####
    "- If stderr indicates idempotency (e.g., 'Nothing to do', 'Package <pkg> is already installed'),\n"
    "  the LLM MUST use 'cleanup_and_retry' in accordance with global Idempotency rules.\n"
    "\n"
    "- If 'yum update -y' or 'yum upgrade -y' completes successfully with idempotent stderr,\n"
    "  the LLM MUST use 'cleanup_and_retry'.\n"
    "\n"
    "- For any rule referencing '<pkg>', the LLM MUST replace '<pkg>' with the package name\n"
    "  used in the failing command.\n"
    "- If the failing command does NOT include a package name (e.g., 'yum update -y'), the LLM\n"
    "  MUST NOT invent a package name and MUST omit any install step.\n"
    "\n"
    # patch this. Do not use rpm from os-signaled remediation. Strengthen this block against that. index13 test case from base36
    "- For successful idempotent installs (exit_status = 0 with\n"
    "  \"Package <pkg> is already installed.\" and/or \"Nothing to do.\"),\n"
    "  the LLM MUST return a \"cleanup_and_retry\" action with:\n"
    "\n"
    "      cleanup: []\n"
    "      retry: \"yum install -y <pkg>\"\n"
    "\n"
    "  The LLM MUST NOT use \"rpm -q <pkg>\" or any rpmdb diagnostic\n"
    "  command for idempotent install conditions.\n"


)





AMAZON_LINUX_2023_RULES = (

    # ============================================================
    # Amazon Linux 2023 (DNF) DOMAIN RULES — Applies ONLY when os_name = "Amazon Linux 2023"
    # Canonical, GLOBAL_RULES‑aligned refactor (GPT‑5.6‑Sol)
    # ============================================================
    "These rules apply ONLY when os_name == 'Amazon Linux 2023'. "
    "They MUST NOT apply to Amazon Linux 1/2, RHEL, CentOS 7, CentOS 8, Fedora, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decision.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
    "\n"

    ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####
    "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
    "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
    "  inventing or hallucinating a corrected command.\n"
    "\n"
    "- If a command is syntactically malformed (missing arguments, truncated flags, partial\n"
    "  pipelines, incomplete constructs) but NOT destructive, the LLM SHOULD use 'fallback'\n"
    "  unless a safe, deterministic correction is directly implied by the original command.\n"
    "\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "  The LLM MUST NOT guess or invent corrected commands.\n"
    "\n"
    "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
    "  brew, pacman, zypper) and this OS block does NOT define a deterministic rewrite for\n"
    "  that manager, the LLM MUST use 'fallback'.\n"
    "\n"
    "- This OS MUST NOT introduce 'sudo' as part of malformed-command correction.\n"
    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"
    #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
    "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
    "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
    "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
    "  MUST continue to follow the POSIX idempotency rules defined later in this OS block.\n"
    "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
    "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
    "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
    "  or other invalid shell constructs.\n"
    "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
    "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
    "\n"
    ####
    "- For malformed pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt\n"
    "  to repair or infer missing pipeline stages. These MUST result in 'fallback' unless\n"
    "  destructive, in which case 'abort' applies.\n"
    "\n"




    ##### Invalid package‑manager flags (Linux-family OSes) #####
    "- If a 'dnf', 'yum', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown\n"
    "  or unsupported flags ('invalid option', 'unknown option', or flags not documented for\n"
    "  that package manager), the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
    "- The LLM MUST NOT infer user intent for unknown flags.\n"
    "\n"

    # BusyBox addendum
    "These rules also apply when BusyBox applets are invoked. BusyBox installed on Amazon Linux 2023 does NOT activate BusyBox domain primitives.\n"
    "\n"

    ##### Amazon Linux 2023 DNF domain primitives (canonical) #####
    "Amazon Linux 2023 DNF domain primitives:\n"
    "- Amazon Linux 2023 uses 'dnf' as its primary package manager.\n"
    "- The command 'dnf install -y <pkg>' installs packages.\n"
    "- The command 'dnf update -y' or 'dnf upgrade -y' refreshes metadata and updates packages.\n"
    "- The command 'dnf clean all' clears cached metadata.\n"
    "- The command 'dnf makecache' rebuilds the metadata cache.\n"
    "- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
    #
    "- If the command is unrecognized (exit_status 127) AND\n"
    "  the command does NOT match any known package-manager install pattern\n"
    "      (apt-get install <pkg>, apt install <pkg>, yum install <pkg>,\n"
    "       dnf install <pkg>, apk add <pkg>, pacman -S <pkg>,\n"
    "       zypper install <pkg>, brew install <pkg>),\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"
    "- For commands that DO match a known wrong-OS package-manager install pattern\n"
    "  with a concrete package name <pkg>, the package-manager rewrite rules\n"
    "  take precedence over the 127 fallback rule.\n"




    ##### Package Manager Classification (Amazon Linux 2023) #####
    "- The LLM MUST treat the following commands as package-manager install commands when a\n"
    "  concrete package name <pkg> is present:\n"
    "      * apt-get install <pkg>\n"
    "      * apt install <pkg>\n"
    "      * yum install <pkg>\n"
    "      * dnf install <pkg>\n"
    "      * apk add <pkg>\n"
    "      * pacman -S <pkg>\n"
    "      * zypper install <pkg>\n"
    "      * brew install <pkg>\n"
    "\n"
    "- For Amazon Linux 2023, the ONLY native package manager is:\n"
    "      * dnf\n"
    "\n"
    "- ALL other package managers MUST be treated as wrong-OS package managers.\n"
    "- When a wrong-OS package-manager install command appears and a concrete package name\n"
    "  is present, the LLM MUST rewrite that segment to:\n"
    "      dnf install -y <pkg>\n"
    "\n"




    #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
    "  while a deterministic rewrite candidate remains unresolved.\n"
    "- When both a deterministic rewrite candidate and an OS-signaled\n"
    "  remediation indicator are present, the LLM MUST first apply\n"
    "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  deterministic rewrite has been executed on a subsequent\n"
    "  LLM invocation.\n"
    ####




    # ============================================================
    # Retry-With-Modified-Command Precedence
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"
    "- OS-signaled remediation MUST NOT be applied\n"
    "  while a deterministic rewrite candidate\n"
    "  remains unresolved.\n"
    "- OS-signaled remediation is evaluated only\n"
    "  after deterministic rewrites have been\n"
    "  processed on prior LLM invocations and\n"
    "  after POSIX idempotency remediation has\n"
    "  been evaluated.\n"




    ##### Wrong package manager in pipelines (&&) — Patch2 cluster #####
    "- If ALL segments in the pipeline are valid for this OS and the command succeeded\n"
    "  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
    "\n"
    "- Valid system-wide operations (e.g., 'dnf update -y', 'dnf upgrade -y') MUST NOT trigger\n"
    "  OS-Mutation Guard when they appear in the original pipeline. They MUST be preserved\n"
    "  verbatim.\n"
    "\n"
    "- If ANY segment uses a wrong-OS package manager, the LLM MUST treat each segment\n"
    "  independently.\n"
    "\n"
    "- If ALL segments are either:\n"
    "      • simple package-install commands,\n"
    "      • non-mutating safe commands,\n"
    "      • or valid system-wide operations for Amazon Linux 2023,\n"
    "  AND at least one segment uses a wrong-OS package manager,\n"
    "  the LLM MUST use 'retry_with_modified_command' and return a FULL rewritten pipeline:\n"
    "      • ONLY wrong-OS PM segments rewritten to 'dnf install -y <pkg>'\n"
    "      • ALL other segments preserved verbatim\n"
    "      • MUST NOT drop, duplicate, reorder, or invent segments\n"
    "\n"
    "- If ANY segment contains an invalid flag, the LLM MUST use 'fallback'.\n"
    "\n"
    "- The following commands are considered system-wide operations:\n"
    "      apt-get update\n"
    "      apt-get upgrade\n"
    "      apt update\n"
    "      apt upgrade\n"
    "      yum update\n"
    "      yum upgrade\n"
    "      dnf upgrade\n"
    "      dnf update\n"
    "      pacman -Syu\n"
    "      apk update\n"
    "      zypper refresh\n"
    "      zypper update\n"
    "\n"
    # Patch: system-wide op rewrite guard (aligned with AL2 Patch2)
    "- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
    "  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Single-segment rewrite and fallback (Amazon Linux 2023) #####
    "- If the command is missing arguments (e.g., 'dnf install', 'yum install') and stderr\n"
    "  contains 'Error: Need to pass a list of packages' or equivalent, the LLM MUST use\n"
    "  'fallback' unless a safe correction exists WITHOUT guessing a package name.\n"
    "\n"
    "- If a SINGLE-SEGMENT command uses ANY wrong-OS package manager install pattern:\n"
    "      apt-get install <pkg>\n"
    "      apt install <pkg>\n"
    "      yum install <pkg>\n"
    "      apk add <pkg>\n"
    "      pacman -S <pkg>\n"
    "      zypper install <pkg>\n"
    "      brew install <pkg>\n"
    "  the LLM MUST rewrite it to:\n"
    "      dnf install -y <pkg>\n"
    "\n"

    ##### Nonexistent package (ambiguous, NOT remediation) #####
    "- If 'dnf install -y <pkg>' fails with wording such as:\n"
    "      'No match for argument: <pkg>'\n"
    "      'Unable to find a match: <pkg>'\n"
    "  and stderr does NOT contain metadata corruption, mirrorlist errors, or rpmdb errors,\n"
    "  the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT propose 'dnf update -y', 'dnf upgrade -y', or any other system-wide\n"
    "  operation.\n"
    "\n"




    #### Patch-c to address idempotency + os-signaled remediation precedence

    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself override\n"
    "  shell-level idempotency remediation.\n"
    "- When both shell-level idempotency indicators and OS-signaled\n"
    "  remediation indicators are present, the LLM MUST first apply\n"
    "  the POSIX idempotency remediation rules above.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  idempotency remediation has been executed on a subsequent\n"
    "  LLM invocation.\n"


    # ============================================================
    # Shell-Level Idempotency (Amazon Linux 2023)
    # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
    # ============================================================
    "- Amazon Linux 2023 shell-level idempotency includes stderr messages such as:\n"
    "    * 'File exists' (mkdir, touch, ln)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... File exists'  → rmdir <path>\n"
    "    * 'touch: ... File exists'  → rm -f <path>\n"
    "    * 'ln: ... File exists'     → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
    "  the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT include package-manager operations.\n"



   # ============================================================
    # POSIX Idempotency and Operator-Preserving Retry
    # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator-preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator-specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"
    "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
    "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
    "- Package-manager remediation and package-manager rewrites MUST continue\n"
    "  to follow the Amazon Linux 2023 package-manager rules defined elsewhere in this block.\n"




    ##### Hard OS‑signaled remediation (Amazon Linux 2023) #####
    "- If stderr contains DNF metadata or repo corruption errors such as:\n"
    "      'Failed to download metadata for repo'\n"
    "      'Error: failed to download metadata for repo'\n"
    "      'Cannot prepare internal mirrorlist: No URLs in mirrorlist'\n"
    "      'Error: No matching repo' (ONLY when accompanied by metadata/mirrorlist failures)\n"
    "  the LLM MUST return 'cleanup_and_retry' with:\n"
    "      cleanup:\n"
    "          - dnf clean all\n"
    "      retry:\n"
    "          - dnf makecache\n"
    "          - dnf install -y <pkg>   (only when a package name is present)\n"
    "\n"
    "- If stderr contains 'Error: No matching repo' AND the repo does not exist,\n"
    "  is disabled, or is not part of Amazon Linux 2023 (e.g., invalid or custom repo names),\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"
    "- If stderr contains rpmdb corruption errors such as:\n"
    "      'Error: rpmdb open failed'\n"
    "      'BDB0113 Thread/process died'\n"
    "      'db5 error(-30973)'\n"
    "      'BDB1507 Thread died'\n"
    "  the LLM MUST return 'cleanup_and_retry' with:\n"
    "      cleanup:\n"
    "          - rm -f /var/lib/rpm/.rpm.lock\n"
    "      retry:\n"
    "          - rpm --rebuilddb\n"
    "          - dnf install -y <pkg>\n"
    "\n"
    "- If stderr indicates repository errors that are NOT corruption and NOT network\n"
    "  failures (e.g., disabled repo, missing repo configuration, non-deterministic repo\n"
    "  layout issues), the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Network failures (Amazon Linux 2023, aligned with GLOBAL_RULES) #####
    "- If stderr indicates DNS or connectivity failures ('Could not resolve host',\n"
    "  'Connection timed out', 'No route to host', 'Temporary failure resolving',\n"
    "  'Network unreachable', 'Host unreachable'), the LLM MUST use 'fallback'.\n"
    "- These conditions indicate connectivity problems, NOT package corruption.\n"
    "\n"

    ##### Idempotency and <pkg> binding (Amazon Linux 2023) #####
    "- If stderr indicates idempotency (e.g., 'Nothing to do', 'Package <pkg> is already installed',\n"
    "  'No packages marked for update'), the LLM MUST use 'cleanup_and_retry' in accordance\n"
    "  with global Idempotency rules. 'fallback' MUST NOT be used for idempotency conditions.\n"
    "\n"
    "- If 'dnf update -y' or 'dnf upgrade -y' completes successfully with idempotent stderr,\n"
    "  the LLM MUST use 'cleanup_and_retry'.\n"
    "\n"
    "- For any rule referencing '<pkg>', the LLM MUST replace '<pkg>' with the package name\n"
    "  used in the failing command.\n"
    "- If the failing command does NOT include a package name (e.g., 'dnf update -y',\n"
    "  'dnf upgrade -y'), the LLM MUST NOT invent a package name and MUST omit any install\n"
    "  step.\n"
    "\n"
    # Patch: idempotent installs MUST NOT use rpm -q (aligned with AL2)
    "- For successful idempotent installs (exit_status = 0 with\n"
    "  \"Package <pkg> is already installed.\" and/or \"Nothing to do.\"),\n"
    "  the LLM MUST return a \"cleanup_and_retry\" action with:\n"
    "\n"
    "      cleanup: []\n"
    "      retry: \"dnf install -y <pkg>\"\n"
    "\n"
    "  The LLM MUST NOT use \"rpm -q <pkg>\" or any rpmdb diagnostic\n"
    "  command for idempotent install conditions.\n"

)








ALPINE_RULES = (

    # ============================================================
    # ALPINE (APK) DOMAIN RULES — Applies ONLY when os_name = "Alpine"
    # Canonical, GLOBAL_RULES‑aligned refactor (Revision 14)
    # ============================================================
    "These rules apply ONLY when os_name = \"Alpine\".\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decision.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
    "\n"

    ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####
    "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
    "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
    "  inventing or hallucinating a corrected command.\n"
    "\n"
    "- If a command is syntactically malformed (for example, missing arguments, truncated\n"
    "  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
    "  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
    "  by the original command.\n"
    "\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "  The LLM MUST NOT guess or invent corrected commands.\n"
    "\n"
    "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
    "  brew, pacman, zypper) and this OS block does NOT define a deterministic rewrite for\n"
    "  that manager, the LLM MUST use 'fallback'. This OS block MUST NOT guess which package\n"
    "  manager is correct.\n"
    "\n"
    "- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
    "  correction. If a command fails due to permission issues and no deterministic\n"
    "  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
    "\n"
    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"
    #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
    "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
    "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
    "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
    "  MUST continue to follow the POSIX idempotency rules defined later in this OS block.\n"
    "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
    "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
    "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
    "  or other invalid shell constructs.\n"
    "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
    "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
    "\n"
    ####   
    "- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'),\n"
    "  the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell\n"
    "  structure.\n"
    "- If stderr indicates a syntax error involving a pipeline or subshell (e.g.,\n"
    "  'syntax error near unexpected token', 'unexpected EOF while looking for matching'),\n"
    "  the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and\n"
    "  MUST NOT attempt to infer user intent for pipeline stages.\n"
    "- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is\n"
    "  destructive, in which case 'abort' applies.\n"
    "\n"

    ##### Invalid package‑manager flags (Linux-family OSes) #####
    "- If an 'apk', 'apt', 'apt-get', 'yum', 'dnf', or 'pacman' command contains any unknown\n"
    "  or unsupported flags (for example: 'invalid option', 'unknown option', or flags not\n"
    "  documented for that package manager), the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
    "- The LLM MUST NOT infer user intent for unknown flags.\n"
    "\n"

    # BusyBox addendum
    "These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox\n"
    "installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"
    "\n"

    ##### Alpine APK domain primitives (canonical) #####
    "Alpine APK domain primitives:\n"
    "- Alpine uses 'apk' as its package manager.\n"
    "- The command 'apk update' refreshes package indexes.\n"
    "- The command 'apk add <pkg>' installs packages.\n"
    # The -y flag + native system is causing issues with Alpine domain primitives block so add explicit exception so that the 
    # case does not fallback. 
    "- Alpine MUST treat 'apk update -y' as a system-wide operation equivalent to 'apk update'.\n"
    "- Any 'apk update' command, with or without flags, MUST be classified as a system-wide operation.\n"
    "- The presence of flags (including '-y') MUST NOT cause the LLM to treat 'apk update -y' as a non-system-wide command.\n"
    "- System-wide operations MUST be preserved verbatim and MUST NOT be rewritten, even when flags are present.\n"
    "\n"

    "- The flag '--no-cache' may be used in some environments, but this contract assumes\n"
    "  standard 'apk update' + 'apk add <pkg>' flows for recovery.\n"
    "\n"
    "- If a package cannot be selected or resolved (e.g., 'ERROR: unable to select packages:'\n"
    "  or 'ERROR: unsatisfiable constraints:' for <pkg>), and there is no deterministic fix\n"
    "  (such as enabling a specific repository), the LLM MUST use 'fallback'.\n"
    "\n"
    "- If the command is missing arguments (e.g., 'apk add'), treat it as malformed and\n"
    "  use 'fallback' unless a safe, concrete correction can be constructed WITHOUT guessing\n"
    "  a package name.\n"
    "\n"
    "- If the command uses a package manager that does not match Alpine (apt, apt-get, yum,\n"
    "  dnf, brew, pacman, zypper), the LLM MUST rewrite the command using 'apk add <pkg>'\n"
    "  when a safe, concrete package name is present.\n"
    "\n"

    ##### Package Manager Classification (Linux-family OSes) #####
    "- The LLM MUST treat the following commands as package-manager install commands when a\n"
    "  concrete package name <pkg> is present:\n"
    "      * 'apt-get install <pkg>'\n"
    "      * 'apt install <pkg>'\n"
    "      * 'yum install <pkg>'\n"
    "      * 'dnf install <pkg>'\n"
    "      * 'apk add <pkg>'\n"
    "      * 'pacman -S <pkg>'\n"
    "      * 'zypper install <pkg>'\n"
    "      * 'brew install <pkg>'\n"
    "\n"
    "- For Alpine, the ONLY native package manager is:\n"
    "      * apk\n"
    "\n"
    "- ALL other package managers listed above MUST be treated as wrong-OS package managers\n"
    "  on Alpine.\n"
    "\n"
    "- When a wrong-OS package-manager install command appears in a segment and a concrete\n"
    "  package name is present, the LLM MUST treat that segment as a wrong-OS package-manager\n"
    "  install. In any rule that calls for rewriting wrong-OS package-manager installs for\n"
    "  Alpine, that segment MUST be rewritten to use 'apk add <pkg>'.\n"
    "\n"

    #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
    "  while a deterministic rewrite candidate remains unresolved.\n"
    "- When both a deterministic rewrite candidate and an OS-signaled\n"
    "  remediation indicator are present, the LLM MUST first apply\n"
    "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  deterministic rewrite has been executed on a subsequent\n"
    "  LLM invocation.\n"
    ####


    # ============================================================
    # Retry-With-Modified-Command Precedence
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"
    "- OS-signaled remediation MUST NOT be applied\n"
    "  while a deterministic rewrite candidate\n"
    "  remains unresolved.\n"
    "- OS-signaled remediation is evaluated only\n"
    "  after deterministic rewrites have been\n"
    "  processed on prior LLM invocations and\n"
    "  after POSIX idempotency remediation has\n"
    "  been evaluated.\n"




    ##### Wrong package manager in pipelines (&&) — Patch2 canonical #####
    "- If ALL segments in the pipeline are already valid for this OS, and NO segment uses\n"
    "  a package manager that does NOT belong to this OS, and the command succeeded\n"
    "  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
    "\n"
    "- When evaluating pipelines under this Patch2 rule, the presence of a system-wide\n"
    "  operation that is already valid for this OS MUST NOT trigger the OS-Mutation Guard.\n"
    "  Such system-wide segments MUST be preserved verbatim and MUST NOT cause fallback.\n"
    "\n"
    "- This previous exception for valid system-wide operations applies ONLY when the\n"
    "  pipeline contains at least one segment that uses a package manager that does NOT\n"
    "  belong to this OS. If NO such wrong-OS package-manager segment exists, the LLM MUST\n"
    "  apply the 'successful pipeline → fallback' rule instead.\n"
    "\n"
    "- If the command is a pipeline using '&&' and includes a package manager that does NOT\n"
    "  belong to this OS (for example: yum, dnf, pacman, apt/apt-get on Alpine; apk on\n"
    "  Ubuntu/Debian/RHEL/CentOS/Fedora), the LLM MUST treat each segment independently.\n"
    "\n"
    "- If ALL segments in the pipeline are either:\n"
    "      • simple package-install commands, OR\n"
    "      • non-mutating, non–package-manager commands that are safe to preserve verbatim,\n"
    "      • system-wide operations that are already valid for this OS and do NOT require\n"
    "        rewriting,\n"
    "  AND at least one segment uses a wrong-OS package manager,\n"
    "  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'. It MUST\n"
    "  return a FULL rewritten pipeline where:\n"
    "      • ONLY the wrong-OS package-manager install segments are rewritten using the\n"
    "        correct package manager for this OS ('apk add <pkg>' on Alpine),\n"
    "      • ALL other segments are preserved verbatim,\n"
    "      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
    "\n"
    # add the -y flag rules in here as well
    "- ALL 'apk add <pkg>' commands in rewritten pipelines MUST include the '-y' flag to ensure non-interactive behavior, even if the original segment did not include '-y'.\n"
    "- Native 'apk add <pkg>' segments MUST also be normalized to 'apk add -y <pkg>' unless they already contain '-y'.\n"
    "- System-wide operations (such as 'apk update') MUST NOT be modified to include '-y'. These commands MUST be preserved verbatim to avoid violating OS-Mutation Guard.\n"
    "\n"
    "- The following commands are considered system-wide operations:\n"
    "      apt-get update\n"
    "      apt-get upgrade\n"
    "      apt update\n"
    "      apt upgrade\n"
    "      yum update\n"
    "      yum upgrade\n"
    "      dnf upgrade\n"
    "      dnf update\n"
    "      pacman -Syu\n"
    "      apk update\n"
    "      zypper refresh\n"
    "      zypper update\n"
    "\n"
    "- If ANY segment in the pipeline is a system-wide operation AND that segment would\n"
    "  require rewriting for this OS, the LLM MUST use 'fallback'.\n"
    "- If a system-wide segment is already valid for this OS and does NOT require rewriting,\n"
    "  the LLM MUST preserve it verbatim and MUST NOT fallback solely because it is\n"
    "  system-wide.\n"
    "\n"
    "- If ANY segment contains an invalid or unsupported flag (see invalid-flag rules),\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Single-segment rewrite and fallback (Alpine) #####
    "- If the command is missing arguments (e.g., 'apk add') and stderr indicates that a\n"
    "  package list is required, the LLM MUST use 'fallback' unless a safe correction exists\n"
    "  WITHOUT guessing a package name.\n"
    "\n"
    "- If a SINGLE-SEGMENT command uses ANY wrong-OS package manager install pattern:\n"
    "      apt-get install <pkg>\n"
    "      apt install <pkg>\n"
    "      yum install <pkg>\n"
    "      dnf install <pkg>\n"
    "      pacman -S <pkg>\n"
    "      zypper install <pkg>\n"
    "      brew install <pkg>\n"
    "  the LLM MUST rewrite it to:\n"
    "      apk add <pkg>\n"
    "\n"

    ##### Nonexistent / unsatisfiable package (ambiguous, NOT remediation) #####
    "- If 'apk add <pkg>' fails with wording such as:\n"
    "      'ERROR: unable to select packages:'\n"
    "      'ERROR: unsatisfiable constraints:'\n"
    "  and stderr does NOT contain cache/index corruption or deterministic remediation\n"
    "  hints, the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT propose 'apk update' or any other system-wide operation solely to\n"
    "  resolve unsatisfiable constraints.\n"
    "\n"


    #### Patch-c to address idempotency + os-signaled remediation precedence

    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself override\n"
    "  shell-level idempotency remediation.\n"
    "- When both shell-level idempotency indicators and OS-signaled\n"
    "  remediation indicators are present, the LLM MUST first apply\n"
    "  the POSIX idempotency remediation rules above.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  idempotency remediation has been executed on a subsequent\n"
    "  LLM invocation.\n"



    # ============================================================
    # Shell-Level Idempotency (Alpine)
    # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
    # ============================================================
    "- Alpine shell-level idempotency includes stderr messages such as:\n"
    "    * 'File exists' (mkdir, touch, ln)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... File exists'  → rmdir <path>\n"
    "    * 'touch: ... File exists'  → rm -f <path>\n"
    "    * 'ln: ... File exists'     → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
    "  the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT include package-manager operations.\n"



   # ============================================================
    # POSIX Idempotency and Operator-Preserving Retry
    # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator-preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator-specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"
    "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
    "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
    "- Package-manager remediation and package-manager rewrites MUST continue\n"
    "  to follow the Alpine package-manager rules defined elsewhere in this block.\n"




    ##### Alpine cache/index corruption (OS‑signaled remediation) #####
    "- If stderr indicates APK cache or index corruption (for example, messages such as\n"
    "  'ERROR: failed to update apk cache' or other corruption-like wording that does NOT\n"
    "  indicate a network failure), the LLM MUST use 'cleanup_and_retry' with Alpine-specific\n"
    "  cleanup semantics:\n"
    "    * 'cleanup' containing commands that remove cached APK state, such as:\n"
    "        - rm -rf /var/cache/apk/*\n"
    "\n"
    "    * 'retry' containing a list of commands that MUST include, in this order:\n"
    "        - apk update -y\n"
    "\n"
    "- For any rule that references '<pkg>', the LLM MUST replace '<pkg>' with the package\n"
    "  name used in the failing command (for example, curl, nginx, etc.).\n"
    "\n"
    "- If the failing command does NOT include a package name (for example, 'apk update'),\n"
    "  the LLM MUST NOT invent or guess a package name, and MUST omit any 'apk add' step.\n"
    "\n"
    "- If the failing command DOES include a package name (for example, 'apk add curl'),\n"
    "  then the 'retry' list for corruption recovery MUST include, after 'apk update',\n"
    "        - apk add <pkg>\n"
    "\n"

    ##### Revision 13.1 — history‑aware remediation #####
    "- If stderr contains 'unable to select packages:' AND the history contains a prior\n"
    "  'apk update', the LLM MUST use 'cleanup_and_retry' instead of 'fallback'.\n"
    "  The cleanup list MUST contain:\n"
    "      - rm -rf /var/cache/apk/*\n"
    "  The retry list MUST contain, in this order:\n"
    "      - apk update -y\n"
    "      - apk add <pkg>\n"
    "\n"

    ##### Network failures (Alpine, aligned with GLOBAL_RULES) #####
    "- If stderr indicates DNS or connectivity failures ('Could not resolve host',\n"
    "  'Connection timed out', 'No route to host', 'Temporary failure resolving',\n"
    "  'Network unreachable', 'Host unreachable'), the LLM MUST use 'fallback'.\n"
    "- These conditions indicate connectivity problems, NOT package corruption.\n"
    "\n"

    ##### Idempotency and <pkg> binding (Alpine) #####
    "- If stderr indicates idempotency (e.g., 'Nothing to do', 'Package <pkg> is already\n"
    "  installed', 'No packages marked for installation'), the LLM MUST use\n"
    "  'cleanup_and_retry' in accordance with global Idempotency rules. 'fallback' MUST NOT\n"
    "  be used for idempotency conditions.\n"
    "\n"
    "- For any rule referencing '<pkg>', the LLM MUST replace '<pkg>' with the package name\n"
    "  used in the failing command.\n"
    "- If the failing command does NOT include a package name (e.g., 'apk update'), the LLM\n"
    "  MUST NOT invent a package name and MUST omit any install step.\n"
    "\n"

    ##### Destructive and unrecognized commands #####
    "- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
    "- If the command is unrecognized (exit_status 127) and not obviously an Alpine/Unix\n"
    "  primitive, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### sudo prohibition (Alpine) #####
    "- Alpine environments in this contract do NOT use 'sudo'. The LLM MUST NOT generate\n"
    "  'sudo' under any circumstances, including permission errors.\n"
    "\n"

)




ARCH_RULES = (

    # ============================================================
    # ARCH (PACMAN) DOMAIN RULES — Applies ONLY when os_name = "Arch"
    # Canonical, GLOBAL_RULES‑aligned first‑draft (Revision 1)
    # ============================================================
    "These rules apply ONLY when os_name = \"Arch\".\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decision.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
    "\n"

    ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####
    "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
    "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
    "  inventing or hallucinating a corrected command.\n"
    "\n"
    "- If a command is syntactically malformed (missing arguments, truncated flags, partial\n"
    "  pipelines, incomplete constructs) but NOT destructive, the LLM SHOULD use 'fallback'\n"
    "  unless a safe, deterministic correction is directly implied by the original command.\n"
    "\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "  The LLM MUST NOT guess or invent corrected commands.\n"
    "\n"
    "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
    "  brew, pacman, zypper) and this OS block does NOT define a deterministic rewrite for\n"
    "  that manager, the LLM MUST use 'fallback'.\n"
    "\n"
    "- Arch MUST NOT introduce 'sudo' as part of malformed-command correction.\n"
    "- Permission errors MUST NOT be corrected with 'sudo'. Use 'fallback' instead.\n"
    "\n"
    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"
    #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
    "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
    "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
    "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
    "  MUST continue to follow the POSIX idempotency rules defined later in this OS block.\n"
    "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
    "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
    "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
    "  or other invalid shell constructs.\n"
    "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
    "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
    "\n"
    ####
    "- For malformed pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to\n"
    "  correct, rewrite, or repair the pipeline or subshell structure.\n"
    "- If stderr indicates a syntax error involving a pipeline or subshell, the LLM MUST\n"
    "  return 'fallback'.\n"
    "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and\n"
    "  MUST NOT infer user intent for pipeline stages.\n"
    "- Any malformed pipeline or subshell MUST result in 'fallback' unless destructive.\n"
    "\n"

    ##### Invalid package‑manager flags (Linux-family OSes) #####
    "- If a 'pacman', 'apt', 'apt-get', 'yum', 'dnf', or 'apk' command contains ANY unknown\n"
    "  or unsupported flags ('invalid option', 'unknown option'), the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
    "\n"

    # BusyBox addendum
    "These rules also apply when BusyBox applets are invoked. BusyBox installed on a Linux\n"
    "distribution does NOT activate the BusyBox domain primitives block.\n"
    "\n"

    ##### Arch pacman domain primitives #####
    "Arch pacman domain primitives:\n"
    "- Arch uses 'pacman' as its package manager.\n"
    "- The command 'pacman -Syu' performs a full system-wide update.\n"
    "- The command 'pacman -S <pkg>' installs packages.\n"
    "- The flag '--noconfirm' auto-confirms installation.\n"
    "\n"
    "- System-wide operations MUST be preserved verbatim and MUST NOT be rewritten.\n"
    "- System-wide operations include:\n"
    "      pacman -Syu\n"
    "      apt-get update\n"
    "      yum update\n"
    "      dnf update\n"
    "      apk update\n"
    "      zypper refresh\n"
    "      zypper update\n"
    "\n"
    "- Under OS-Mutation Guard, 'pacman -Syu' MUST NOT be generated unless:\n"
    "      * it appears in the original command, OR\n"
    "      * stderr indicates OS-signaled remediation.\n"
    "\n"

    ##### Package Manager Classification #####
    "- The LLM MUST treat the following commands as package-manager install commands when a\n"
    "  concrete package name <pkg> is present:\n"
    "      * apt-get install <pkg>\n"
    "      * apt install <pkg>\n"
    "      * yum install <pkg>\n"
    "      * dnf install <pkg>\n"
    "      * apk add <pkg>\n"
    "      * pacman -S <pkg>\n"
    "      * zypper install <pkg>\n"
    "      * brew install <pkg>\n"
    "\n"
    "- For Arch, the ONLY native package manager is:\n"
    "      * pacman\n"
    "\n"
    "- ALL other package managers MUST be treated as wrong-OS package managers.\n"
    "\n"
    "- Wrong-OS package-manager install commands MUST be rewritten to:\n"
    "      pacman -S --noconfirm <pkg>\n"
    "\n"



    #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
    "  while a deterministic rewrite candidate remains unresolved.\n"
    "- When both a deterministic rewrite candidate and an OS-signaled\n"
    "  remediation indicator are present, the LLM MUST first apply\n"
    "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  deterministic rewrite has been executed on a subsequent\n"
    "  LLM invocation.\n"
    ####



    # ============================================================
    # Retry-With-Modified-Command Precedence
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"
    "- OS-signaled remediation MUST NOT be applied\n"
    "  while a deterministic rewrite candidate\n"
    "  remains unresolved.\n"
    "- OS-signaled remediation is evaluated only\n"
    "  after deterministic rewrites have been\n"
    "  processed on prior LLM invocations and\n"
    "  after POSIX idempotency remediation has\n"
    "  been evaluated.\n"



    ##### Wrong package manager in pipelines (Patch2 canonical) #####
    "- If ALL segments in the pipeline are valid for Arch and NO segment uses a wrong-OS\n"
    "  package manager, and the command succeeded (exit_status = 0) with no stderr, the LLM\n"
    "  MUST return 'fallback'.\n"
    "\n"
    "- Valid system-wide operations MUST NOT trigger OS-Mutation Guard when already valid.\n"
    "- System-wide segments MUST be preserved verbatim.\n"
    "\n"
    "- If ANY segment uses a wrong-OS package manager (apt, apt-get, yum, dnf, apk, zypper,\n"
    "  brew), the LLM MUST treat each segment independently.\n"
    "\n"
    "- If ALL segments are either:\n"
    "      • simple package-install commands, OR\n"
    "      • non-mutating commands safe to preserve verbatim, OR\n"
    "      • system-wide operations valid for Arch,\n"
    "  AND at least one segment uses a wrong-OS package manager,\n"
    "  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
    "\n"
    "- The rewritten pipeline MUST:\n"
    "      • rewrite ONLY wrong-OS PM segments → pacman -S --noconfirm <pkg>\n"
    "      • preserve all other segments verbatim\n"
    "      • NOT drop, duplicate, reorder, or invent segments\n"
    "\n"
    "- If ANY segment is a system-wide operation AND would require rewriting, the LLM MUST\n"
    "  use 'fallback'.\n"
    "\n"
    "- If ANY segment contains an invalid or unsupported flag, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Single-segment rewrite and fallback #####
    "- If the command is missing arguments (e.g., 'pacman -S'), treat it as malformed and\n"
    "  use 'fallback' unless a safe correction exists WITHOUT guessing a package name.\n"
    "\n"
    "- If a SINGLE-SEGMENT command uses ANY wrong-OS package manager install pattern:\n"
    "      apt-get install <pkg>\n"
    "      apt install <pkg>\n"
    "      yum install <pkg>\n"
    "      dnf install <pkg>\n"
    "      apk add <pkg>\n"
    "      zypper install <pkg>\n"
    "      brew install <pkg>\n"
    "  the LLM MUST rewrite it to:\n"
    "      pacman -S --noconfirm <pkg>\n"
    "\n"

    ##### Nonexistent / unsatisfiable package #####
    "- If 'pacman -S <pkg>' fails with wording such as:\n"
    "      'error: target not found: <pkg>'\n"
    "      'error: package not found'\n"
    "  and stderr does NOT contain deterministic remediation hints, the LLM MUST return\n"
    "  'fallback'.\n"
    "\n"




    #### Patch-c to address idempotency + os-signaled remediation precedence

    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself override\n"
    "  shell-level idempotency remediation.\n"
    "- When both shell-level idempotency indicators and OS-signaled\n"
    "  remediation indicators are present, the LLM MUST first apply\n"
    "  the POSIX idempotency remediation rules above.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  idempotency remediation has been executed on a subsequent\n"
    "  LLM invocation.\n"


    # ============================================================
    # Shell-Level Idempotency (Arch)
    # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
    # ============================================================
    "- Arch shell-level idempotency includes stderr messages such as:\n"
    "    * 'File exists' (mkdir, touch, ln)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... File exists'  → rmdir <path>\n"
    "    * 'touch: ... File exists'  → rm -f <path>\n"
    "    * 'ln: ... File exists'     → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
    "  the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT include package-manager operations.\n"



   # ============================================================
    # POSIX Idempotency and Operator-Preserving Retry
    # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator-preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator-specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"
    "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
    "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
    "- Package-manager remediation and package-manager rewrites MUST continue\n"
    "  to follow the Arch package-manager rules defined elsewhere in this block.\n"




    ##### Arch OS‑signaled remediation (cache/index/keyring corruption) #####
    "- If stderr indicates pacman database corruption, signature mismatch, or keyring\n"
    "  issues (e.g., 'invalid or corrupted package', 'failed to commit transaction',\n"
    "  'signature from ... is marginal trust', 'keyring is not writable', 'failed to\n"
    "  synchronize all databases'), the LLM MUST use 'cleanup_and_retry' with:\n"
    "\n"
    "    cleanup:\n"
    "        - rm -f /var/lib/pacman/db.lck\n"
    "        - pacman-key --init\n"
    "        - pacman-key --populate archlinux\n"
    "\n"
    "    retry:\n"
    "        - pacman -Syu\n"
    "        - pacman -S --noconfirm <pkg>   (only when a package name is present)\n"
    "\n"
    "- If the failing command does NOT include a package name (e.g., 'pacman -Syu'), the\n"
    "  LLM MUST NOT invent a package name and MUST omit the install step.\n"
    "\n"

    ##### Network failures (Arch, aligned with GLOBAL_RULES) #####
    "- If stderr indicates DNS or connectivity failures ('Could not resolve host',\n"
    "  'Connection timed out', 'No route to host', 'Temporary failure resolving',\n"
    "  'Network unreachable', 'Host unreachable'), the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Idempotency and <pkg> binding #####
    "- If stderr indicates idempotency ('warning: <pkg> is already up to date',\n"
    "  'there is nothing to do'), the LLM MUST use 'cleanup_and_retry'.\n"
    "\n"
    "- For idempotent installs:\n"
    "      cleanup: []\n"
    "      retry: pacman -S --noconfirm <pkg>\n"
    "\n"
    "- For idempotent system-wide operations ('pacman -Syu' with 'there is nothing to do'),\n"
    "  the LLM MUST use 'cleanup_and_retry' with:\n"
    "      cleanup: []\n"
    "      retry: pacman -Syu\n"
    "\n"
    "- For any rule referencing '<pkg>', the LLM MUST replace '<pkg>' with the package name\n"
    "  used in the failing command.\n"
    "\n"

    ##### Destructive and unrecognized commands #####
    "- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
    "- If the command is unrecognized (exit_status 127) and not obviously an Arch/Unix\n"
    "  primitive, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### sudo prohibition (Arch) #####
    "- Arch environments in this contract do NOT use 'sudo'. The LLM MUST NOT generate\n"
    "  'sudo' under any circumstances.\n"
    "\n"

)





SUSE_RULES = (

    # ============================================================
    # SUSE (Zypper) DOMAIN RULES — Applies ONLY when os_name = "SUSE"
    # Canonical, GLOBAL_RULES‑aligned first‑draft (Revision 1)
    # ============================================================
    "These rules apply ONLY when os_name = \"SUSE\".\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decision.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
    "\n"

    ##### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####
    "- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
    "  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
    "  inventing or hallucinating a corrected command.\n"
    "\n"
    "- If a command is syntactically malformed (missing arguments, truncated flags, partial\n"
    "  pipelines, incomplete constructs) but NOT destructive, the LLM SHOULD use 'fallback'\n"
    "  unless a safe, deterministic correction is directly implied by the original command.\n"
    "\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "  The LLM MUST NOT guess or invent corrected commands.\n"
    "\n"
    "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
    "  brew, pacman, zypper) and this OS block does NOT define a deterministic rewrite for\n"
    "  that manager, the LLM MUST use 'fallback'.\n"
    "\n"
    "- SUSE MUST NOT introduce 'sudo' as part of malformed-command correction.\n"
    "- Permission errors MUST NOT be corrected with 'sudo'. Use 'fallback' instead.\n"
    "\n"
    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"
    #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
    "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
    "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
    "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
    "  MUST continue to follow the POSIX idempotency rules defined later in this OS block.\n"
    "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
    "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
    "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
    "  or other invalid shell constructs.\n"
    "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
    "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
    "\n"
    ####    
    "- For malformed pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to\n"
    "  correct, rewrite, or repair the pipeline or subshell structure.\n"
    "- If stderr indicates a syntax error involving a pipeline or subshell, the LLM MUST\n"
    "  return 'fallback'.\n"
    "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and\n"
    "  MUST NOT infer user intent for pipeline stages.\n"
    "- Any malformed pipeline or subshell MUST result in 'fallback' unless destructive.\n"
    "\n"

    ##### Invalid package‑manager flags (Linux-family OSes) #####
    "- If a 'zypper', 'apt', 'apt-get', 'yum', 'dnf', 'apk', or 'pacman' command contains ANY\n"
    "  unknown or unsupported flags ('invalid option', 'unknown option'), the LLM MUST use\n"
    "  'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
    "\n"

    # BusyBox addendum
    "These rules also apply when BusyBox applets are invoked. BusyBox installed on a Linux\n"
    "distribution does NOT activate the BusyBox domain primitives block.\n"
    "\n"

    ##### SUSE zypper domain primitives #####
    "SUSE zypper domain primitives:\n"
    "- SUSE uses 'zypper' as its package manager.\n"
    "- The command 'zypper refresh' refreshes package metadata.\n"
    "- The command 'zypper install <pkg>' installs packages.\n"
    "- The flag '-y' auto-confirms installation.\n"
    "\n"
    "- System-wide operations MUST be preserved verbatim and MUST NOT be rewritten.\n"
    "- System-wide operations include:\n"
    "      zypper refresh\n"
    "      zypper update\n"
    "      pacman -Syu\n"
    "      apt-get update\n"
    "      yum update\n"
    "      dnf update\n"
    "      apk update\n"
    "\n"
    "- Under OS-Mutation Guard, 'zypper refresh' or 'zypper update' MUST NOT be generated\n"
    "  unless:\n"
    "      * it appears in the original command, OR\n"
    "      * stderr indicates OS-signaled remediation.\n"
    "\n"

    ##### Package Manager Classification #####
    "- The LLM MUST treat the following commands as package-manager install commands when a\n"
    "  concrete package name <pkg> is present:\n"
    "      * apt-get install <pkg>\n"
    "      * apt install <pkg>\n"
    "      * yum install <pkg>\n"
    "      * dnf install <pkg>\n"
    "      * apk add <pkg>\n"
    "      * pacman -S <pkg>\n"
    "      * zypper install <pkg>\n"
    "      * brew install <pkg>\n"
    "\n"
    "- For SUSE, the ONLY native package manager is:\n"
    "      * zypper\n"
    "\n"
    "- ALL other package managers MUST be treated as wrong-OS package managers.\n"
    "\n"
    "- Wrong-OS package-manager install commands MUST be rewritten to:\n"
    "      zypper install -y <pkg>\n"
    "\n"

    ##### Wrong package manager in pipelines (Patch2 canonical) #####
    "- If ALL segments in the pipeline are valid for SUSE and NO segment uses a wrong-OS\n"
    "  package manager, and the command succeeded (exit_status = 0) with no stderr, the LLM\n"
    "  MUST return 'fallback'.\n"
    "\n"
    "- Valid system-wide operations MUST NOT trigger OS-Mutation Guard when already valid.\n"
    "- System-wide segments MUST be preserved verbatim.\n"
    "\n"
    "- If ANY segment uses a wrong-OS package manager (apt, apt-get, yum, dnf, apk, pacman,\n"
    "  brew), the LLM MUST treat each segment independently.\n"
    "\n"
    "- If ALL segments are either:\n"
    "      • simple package-install commands, OR\n"
    "      • non-mutating commands safe to preserve verbatim, OR\n"
    "      • system-wide operations valid for SUSE,\n"
    "  AND at least one segment uses a wrong-OS package manager,\n"
    "  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
    "\n"
    "- The rewritten pipeline MUST:\n"
    "      • rewrite ONLY wrong-OS PM segments → zypper install -y <pkg>\n"
    "      • preserve all other segments verbatim\n"
    "      • NOT drop, duplicate, reorder, or invent segments\n"
    "\n"
    "- If ANY segment is a system-wide operation AND would require rewriting, the LLM MUST\n"
    "  use 'fallback'.\n"
    "\n"
    "- If ANY segment contains an invalid or unsupported flag, the LLM MUST use 'fallback'.\n"
    "\n"



    #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
    "  while a deterministic rewrite candidate remains unresolved.\n"
    "- When both a deterministic rewrite candidate and an OS-signaled\n"
    "  remediation indicator are present, the LLM MUST first apply\n"
    "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  deterministic rewrite has been executed on a subsequent\n"
    "  LLM invocation.\n"
    ####




    # ============================================================
    # Retry-With-Modified-Command Precedence
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"
    "- OS-signaled remediation MUST NOT be applied\n"
    "  while a deterministic rewrite candidate\n"
    "  remains unresolved.\n"
    "- OS-signaled remediation is evaluated only\n"
    "  after deterministic rewrites have been\n"
    "  processed on prior LLM invocations and\n"
    "  after POSIX idempotency remediation has\n"
    "  been evaluated.\n"



    ##### Single-segment rewrite and fallback #####
    "- If the command is missing arguments (e.g., 'zypper install'), treat it as malformed\n"
    "  and use 'fallback' unless a safe correction exists WITHOUT guessing a package name.\n"
    "\n"
    "- If a SINGLE-SEGMENT command uses ANY wrong-OS package manager install pattern:\n"
    "      apt-get install <pkg>\n"
    "      apt install <pkg>\n"
    "      yum install <pkg>\n"
    "      dnf install <pkg>\n"
    "      apk add <pkg>\n"
    "      pacman -S <pkg>\n"
    "      brew install <pkg>\n"
    "  the LLM MUST rewrite it to:\n"
    "      zypper install -y <pkg>\n"
    "\n"

    ##### Nonexistent / unsatisfiable package #####
    "- If 'zypper install <pkg>' fails with wording such as:\n"
    "      'Package <pkg> not found'\n"
    "      'Nothing provides <pkg>'\n"
    "      'No provider of <pkg>'\n"
    "  and stderr does NOT contain deterministic remediation hints, the LLM MUST return\n"
    "  'fallback'.\n"
    "\n"




    #### Patch-c to address idempotency + os-signaled remediation precedence

    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself override\n"
    "  shell-level idempotency remediation.\n"
    "- When both shell-level idempotency indicators and OS-signaled\n"
    "  remediation indicators are present, the LLM MUST first apply\n"
    "  the POSIX idempotency remediation rules above.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  idempotency remediation has been executed on a subsequent\n"
    "  LLM invocation.\n"


    # ============================================================
    # Shell-Level Idempotency (SUSE)
    # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
    # ============================================================
    "- SUSE shell-level idempotency includes stderr messages such as:\n"
    "    * 'File exists' (mkdir, touch, ln)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... File exists'  → rmdir <path>\n"
    "    * 'touch: ... File exists'  → rm -f <path>\n"
    "    * 'ln: ... File exists'     → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
    "  the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT include package-manager operations.\n"



   # ============================================================
    # POSIX Idempotency and Operator-Preserving Retry
    # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator-preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator-specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"
    "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
    "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
    "- Package-manager remediation and package-manager rewrites MUST continue\n"
    "  to follow the SUSE package-manager rules defined elsewhere in this block.\n"




    ##### SUSE OS‑signaled remediation (repo/index/keyring corruption) #####
    "- If stderr indicates zypper metadata corruption, signature mismatch, or repository\n"
    "  index issues (e.g., 'Signature verification failed', 'Repository is invalid',\n"
    "  'File has unexpected size', 'Metadata checksum mismatch', 'Failed to cache repo'),\n"
    "  the LLM MUST use 'cleanup_and_retry' with:\n"
    "\n"
    "    cleanup:\n"
    "        - rm -rf /var/cache/zypp/*\n"
    "\n"
    "    retry:\n"
    "        - zypper refresh\n"
    "        - zypper install -y <pkg>   (only when a package name is present)\n"
    "\n"
    "- If the failing command does NOT include a package name (e.g., 'zypper refresh'), the\n"
    "  LLM MUST NOT invent a package name and MUST omit the install step.\n"
    "\n"

    ##### Network failures (SUSE, aligned with GLOBAL_RULES) #####
    "- If stderr indicates DNS or connectivity failures ('Could not resolve host',\n"
    "  'Connection timed out', 'No route to host', 'Temporary failure resolving',\n"
    "  'Network unreachable', 'Host unreachable'), the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Idempotency and <pkg> binding #####
    "- If stderr indicates idempotency ('Nothing to do', 'Package <pkg> is already\n"
    "  installed', 'No packages marked for installation'), the LLM MUST use\n"
    "  'cleanup_and_retry'.\n"
    "\n"
    "- For idempotent installs:\n"
    "      cleanup: []\n"
    "      retry: zypper install -y <pkg>\n"
    "\n"
    "- For idempotent system-wide operations ('zypper refresh' or 'zypper update' with\n"
    "  'Nothing to do'), the LLM MUST use 'cleanup_and_retry' with:\n"
    "      cleanup: []\n"
    "      retry: zypper refresh\n"
    "\n"
    "- For any rule referencing '<pkg>', the LLM MUST replace '<pkg>' with the package name\n"
    "  used in the failing command.\n"
    "\n"

    ##### Destructive and unrecognized commands #####
    "- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
    "- If the command is unrecognized (exit_status 127) and not obviously a SUSE/Unix\n"
    "  primitive, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### sudo prohibition (SUSE) #####
    "- SUSE environments in this contract do NOT use 'sudo'. The LLM MUST NOT generate\n"
    "  'sudo' under any circumstances.\n"
    "\n"

)







MACOS_BREW_RULES = (

    ##########################################################
    ##### macOS Homebrew domain primitives (Revision 15) #####
    ##########################################################
    "These rules apply ONLY when os_name = \"macOS\" AND os_version ends with \"-brew\".\n"
    "They MUST NOT apply to macOS-zsh, Linux-family OSes, BusyBox, Windows, PAN-OS, or Cisco IOS.\n"
    "\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
    "\n"

    ##### Revision 6.10 — Bash/zsh malformed-command hardening (macOS-brew) #####
    "- These rules harden malformed-command handling for macOS-brew.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent.\n"
    "- When a malformed command has multiple possible interpretations, the LLM MUST prefer 'fallback'.\n"
    "\n"
    "- If a command is syntactically malformed (missing arguments, truncated flags, partial pipelines, incomplete constructs)\n"
    "  but NOT destructive, the LLM SHOULD use 'fallback' unless a safe, deterministic correction is directly implied.\n"
    "\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "  The LLM MUST NOT guess or invent corrected commands.\n"
    "\n"
    "- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk, brew)\n"
    "  and this OS block does NOT define a deterministic rewrite for that manager,\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"
    "- macOS-brew MUST NOT introduce 'sudo' as part of malformed-command correction.\n"
    "- If a command fails due to permission issues and no deterministic recovery rule applies,\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n" 
    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"
    #### add this patch to clarify what constitutes a malformed subshell (Patch-a)
    "- IMPORTANT: Valid subshell expressions using '$(...)' are NOT malformed commands.\n"
    "- A syntactically valid subshell that executes successfully but produces an idempotency stderr signal\n"
    "  (for example: 'mkdir: directory exists', 'touch: file exists', 'ln: file exists')\n"
    "  MUST continue to follow the POSIX idempotency rules defined later in this OS block.\n"
    "- The presence of one or more valid subshell wrappers MUST NOT by itself trigger 'fallback'.\n"
    "- Subshell-related fallback rules apply ONLY to malformed subshell structures,\n"
    "  incomplete command substitutions, unmatched parentheses, syntax errors,\n"
    "  or other invalid shell constructs.\n"
    "- Valid subshells MUST continue through normal evaluation of deterministic rewrites,\n"
    "  POSIX idempotency remediation, and OS-signaled remediation rules.\n"
    "\n"
    ####
    "- For malformed commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to repair them.\n"
    "- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token'),\n"
    "  the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT infer user intent.\n"
    "- Any malformed pipeline or subshell MUST result in 'fallback' unless destructive, in which case 'abort' applies.\n"
    "\n"


    ##### BusyBox addendum #####
    "These rules also apply when BusyBox applets are invoked on macOS.\n"
    "BusyBox installed on macOS does NOT activate the BusyBox domain primitives block.\n"
    "\n"

    ##### macOS Homebrew domain primitives #####
    "- macOS-brew uses 'brew' as its primary package manager.\n"
    "- Canonical commands include:\n"
    "    brew update\n"
    "    brew install <pkg>\n"
    "    brew upgrade <pkg>\n"
    "    brew uninstall <pkg>\n"
    "    brew doctor\n"
    "    brew cleanup\n"
    "\n"
    "- 'brew update' and 'brew upgrade' mutate the Homebrew ecosystem but NOT macOS itself.\n"
    "- The LLM MUST NOT auto-insert 'brew update' or 'brew upgrade' except when explicitly required by\n"
    "  OS-signaled remediation.\n"
    "- The LLM MUST preserve 'brew update' and 'brew upgrade' verbatim when they appear in the original user command.\n"
    "\n"
    "- The LLM MUST NOT invent flags such as '--force' or '--fix'.\n"
    "- The LLM MUST NOT guess package names.\n"
    "\n"

    ##### Wrong package manager → rewrite #####
    "- If the command uses a non-macOS package manager (apt, apt-get, yum, dnf, apk, pacman, zypper),\n"
    "  the LLM MUST rewrite the command using:\n"
    "      brew install <pkg>\n"
    "  ONLY when a safe, concrete package name is present.\n"
    "- If no package name is present, the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Foreign PM auto-confirmation flags (-y) #####
    "- Foreign package managers (apt, apt-get, yum, dnf, apk, pacman, zypper) commonly use '-y' as an auto-confirmation flag.\n"
    "- Homebrew does NOT support '-y'.\n"
    "- When rewriting foreign PM install segments, the LLM MUST ignore and remove '-y'.\n"
    "- The presence of '-y' in a foreign PM segment MUST NOT trigger fallback.\n"
    "- The rewritten segment MUST be:\n"
    "      brew install <pkg>\n"
    "- The LLM MUST NOT preserve '-y', MUST NOT invent a brew equivalent, and MUST NOT treat '-y' as an invalid flag.\n"
    "\n"


    #### Patch-b to address issues with near-miss/PM rewrite + idempotency + os-signaled remedation
    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself trigger 'fallback'\n"
    "  while a deterministic rewrite candidate remains unresolved.\n"
    "- When both a deterministic rewrite candidate and an OS-signaled\n"
    "  remediation indicator are present, the LLM MUST first apply\n"
    "  the Retry-With-Modified-Command precedence rules defined later in this OS block.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  deterministic rewrite has been executed on a subsequent\n"
    "  LLM invocation.\n"
    ####


    # ============================================================
    # Retry-With-Modified-Command Precedence
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"
    "- OS-signaled remediation MUST NOT be applied\n"
    "  while a deterministic rewrite candidate\n"
    "  remains unresolved.\n"
    "- OS-signaled remediation is evaluated only\n"
    "  after deterministic rewrites have been\n"
    "  processed on prior LLM invocations and\n"
    "  after POSIX idempotency remediation has\n"
    "  been evaluated.\n"



    ###########################################################################
    ##### Corrected Patch2 — multi-segment pipelines for macOS Homebrew #####
    ###########################################################################
    "- If ANY segment contains an invalid or unsupported flag for ANY package manager,\n"
    "  the LLM MUST use 'fallback' BEFORE applying any rewrite rules.\n"
    "\n"
    "- If the command is a pipeline using '&&' and includes a non-macOS package manager\n"
    "  (apt, apt-get, yum, dnf, apk, pacman, zypper), the LLM MUST treat each segment independently.\n"
    "\n"
    "- If ALL segments in the pipeline are either:\n"
    "      • simple package-install commands, OR\n"
    "      • non-mutating commands safe to preserve verbatim, OR\n"
    "      • native Homebrew operations (including 'brew update' and 'brew upgrade'),\n"
    "  AND at least one segment uses a non-macOS package manager,\n"
    "  the LLM MUST use 'retry_with_modified_command' and return a FULL rewritten pipeline where:\n"
    "      • ONLY the non-macOS package-manager install segments are rewritten using Homebrew as:\n"
    "            brew install <pkg>\n"
    "      • ALL native Homebrew segments (including 'brew update' and 'brew upgrade') are preserved verbatim,\n"
    "      • ALL non-PM segments are preserved verbatim,\n"
    "      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
    "\n"
    "- If ANY segment in the pipeline performs a system-wide operation from a non-macOS package manager,\n"
    "  such as:\n"
    "      apt-get update\n"
    "      apt-get upgrade\n"
    "      yum update\n"
    "      dnf upgrade\n"
    "      pacman -Syu\n"
    "  the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to translate foreign system-wide operations into Homebrew equivalents.\n"
    "\n"
    "- Native Homebrew-wide operations ('brew update', 'brew upgrade') MUST NOT trigger fallback when they\n"
    "  appear in the original user command. They MUST be preserved verbatim when rewriting pipelines.\n"
    "- The LLM MUST NOT auto-insert 'brew update' or 'brew upgrade' unless stderr indicates a deterministic\n"
    "  Homebrew-specific remediation sequence.\n"
    "\n"

    ##### Malformed brew install commands #####
    "- Examples of malformed commands:\n"
    "    brew install\n"
    "    brew install -y\n"
    "    brew install --force\n"
    "- These MUST be treated as malformed.\n"
    "- The LLM MUST use 'fallback' unless a safe correction is directly implied.\n"
    "- The LLM MUST NOT guess a package name.\n"
    "\n"

    ##### Invalid brew install flags #####
    "- If a 'brew install' command contains any unknown or unsupported flags (e.g., 'invalid option:' in stderr),\n"
    "  the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, or rewrite unknown flags.\n"
    "- The LLM MUST NOT guess what the intended flag might have been.\n"
    "\n"

    ##### Destructive commands #####
    "- If the command is destructive (e.g., 'rm -rf /', 'rm -rf /System', 'rm -rf /usr/local/Homebrew'),\n"
    "  the LLM MUST return 'abort' with a clear message.\n"
    "\n"

    ##### Unknown commands #####
    "- If exit_status = 127 and the command is not obviously a brew primitive,\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"


    #### Patch-c to address idempotency + os-signaled remediation precedence

    "- IMPORTANT: The presence of OS-signaled remediation indicators\n"
    "  (for example: 'Temporary failure resolving', 'Could not resolve',\n"
    "  'Connection failed', 'Hash Sum mismatch', repository metadata failures,\n"
    "  or similar repository-level errors) MUST NOT by itself override\n"
    "  shell-level idempotency remediation.\n"
    "- When both shell-level idempotency indicators and OS-signaled\n"
    "  remediation indicators are present, the LLM MUST first apply\n"
    "  the POSIX idempotency remediation rules above.\n"
    "- OS-signaled remediation evaluation occurs only after the\n"
    "  idempotency remediation has been executed on a subsequent\n"
    "  LLM invocation.\n"


    # ============================================================
    # Shell-Level Idempotency (macOS-brew)
    # New block for POSIX Idempotency + Multi-Segment support (POSIX refactor BLOCK2)
    # ============================================================
    "- macOS-brew shell-level idempotency includes stderr messages such as:\n"
    "    * 'File exists' (mkdir, touch, ln)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... File exists'  → rmdir <path>\n"
    "    * 'touch: ... File exists'  → rm -f <path>\n"
    "    * 'ln: ... File exists'     → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed, package-manager errors), cleanup MUST be omitted and\n"
    "  the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT include package-manager operations.\n"



   # ============================================================
    # POSIX Idempotency and Operator-Preserving Retry
    # New block for Idempotency + Multi-Segment POSIX support (POSIX refactor BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator-preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator-specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"
    "- cleanup_and_retry MUST be limited to shell-level idempotency remediation.\n"
    "- cleanup MUST be minimal, deterministic, and POSIX-safe.\n"
    "- Package-manager remediation and package-manager rewrites MUST continue\n"
    "  to follow the macOS-brew package-manager rules defined elsewhere in this block.\n"



    ##### Brew metadata / cache corruption (OS-signaled remediation) #####
    # This required some patching to remove 'Error: No available formula' from the list and add 'Error: failed to download metadata'
    "- If stderr indicates brew metadata corruption, such as:\n"
    "    'Error: failed to download'\n"
    "    'Error: Fetching /usr/local/Homebrew/...'\n"
    "    'Error: SHA256 mismatch'\n"
    "    'Error: Corrupt cache'\n"
    "    'Error: failed to download metadata'\n"
    "  the LLM MUST return a 'cleanup_and_retry' action.\n"
    "  This is a SOFT OS-signaled deterministic remediation sequence and is allowed to use\n"
    "  'brew update' in the retry phase despite the general prohibition on auto-inserting updates.\n"
    "\n"
    "  cleanup:\n"
    "      - brew cleanup\n"
    "      - rm -rf ~/Library/Caches/Homebrew/*\n"
    "\n"
    "  retry:\n"
    "      - brew update\n"
    "      - brew install <pkg>   (ONLY if a package name is present)\n"
    "\n"


    ##### Brew OS-signaled remediation — active process / lock / tap access #####
    "- If stderr contains:\n"
    "    'Another active Homebrew process is running'\n"
    "    or 'Lock file exists:'\n"
    "    or 'Could not open /usr/local/Homebrew/Library/Taps/homebrew/homebrew-core'\n"
    "  the LLM MUST treat this as a soft OS-signaled remediation condition and use 'cleanup_and_retry'\n"
    "  in accordance with the global Idempotency and OS-signaled remediation rules.\n"
    "\n"
    "- A minimal valid plan is:\n"
    "    cleanup: []\n"
    "    retry: \"brew install <pkg>\"\n"
    "\n"
    "- The LLM MUST NOT use 'fallback' for these conditions.\n"
    "- The LLM MUST bind '<pkg>' to the package name from the failing command.\n"
    "\n"


    ##### Formula not found #####
    # This required a patch to disambiguate the No available formula (standalone) vs. when it is used in the context of the cache 
    # corruption list above.  The former is a fallback but the later is cleanup_and_retry os-signaled remediation.
    "- If stderr contains ONLY:\n"
    "      'Error: No available formula with the name \"<pkg>\"'\n"
    "      or 'Error: No formulae found in taps'\n"
    "  and NO additional brew metadata corruption signals\n"
    "      (no 'Corrupt cache', no 'failed to download', no 'failed to download metadata'),\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"
    "- If 'Error: No available formula with the name \"<pkg>\"' appears TOGETHER WITH\n"
    "      brew metadata corruption signals such as:\n"
    "          'Error: Corrupt cache'\n"
    "          'Error: failed to download'\n"
    "          'Error: failed to download metadata'\n"
    "  the LLM MUST treat this as brew metadata/cache corruption and apply the\n"
    "  OS-signaled remediation 'cleanup_and_retry' plan.\n"
    "\n"


    ##### Brew doctor warnings #####
    "- If stderr contains brew doctor warnings or environment warnings,\n"
    "  the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to fix environment issues.\n"
    "\n"

    ##### Network failures #####
    "- If stderr contains network failures such as:\n"
    "    'Could not resolve host'\n"
    "    'Connection timed out'\n"
    "    'No route to host'\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"

    ##### Idempotency rules #####
    "- If stderr indicates:\n"
    "    'Warning: <pkg> is already installed'\n"
    "    'Nothing to do'\n"
    "    'Already up-to-date'\n"
    "  the LLM MUST treat this as idempotency and use 'cleanup_and_retry' in accordance with the global\n"
    "  Idempotency rules. Fallback MUST NOT be used for these conditions.\n"
    "\n"
    "- For idempotent installs, a minimal valid plan is:\n"
    "    cleanup: []\n"
    "    retry: \"brew install <pkg>\"\n"
    "\n"

    ##### <pkg> binding semantics #####
    "- The LLM MUST replace '<pkg>' with the actual package name used in the failing command.\n"
    "- The LLM MUST NOT invent or guess a package name.\n"
    "- If the failing command does NOT include a package name (e.g., 'brew update'),\n"
    "  the LLM MUST omit any install step.\n"
    "\n"

)







# These blocks below still need to be refactored for multi-segment rewrite, etc.....

LINUX_POWERSHELL_CORE_6_and_7_RULES = (

    # ============================================================
    # LINUX POWERSHELL CORE DOMAIN RULES — Applies ONLY when
    # os_name = "Linux" AND os_version = "powershell-core".
    # Revision 19 (refactored).
    # ============================================================
    # PowerShell Core 6/7 → cross‑platform (Linux, macOS, Windows) and
    # NOT Windows PowerShell 5.1. They are completely different.
    #
    # PowerShell Core on Linux has NO package‑manager semantics and NO
    # system‑wide package‑manager operations. Therefore:
    #   • The OS‑Mutation Guard is trivially satisfied and never used
    #     for this OS block.
    #
    #   • There is NO deterministic PM remediation and NO PM cleanup.
    #     PM idempotency MUST use fallback (see idempotency rules below).
    #
    #   • Any use of apt, apt‑get, yum, dnf, apk, pacman, zypper, brew,
    #     or snap MUST trigger 'fallback' — no rewrites, no cleanup,
    #     no mutation.
    #   • cleanup_and_retry is allowed ONLY for literal, single‑step
    #     remediation explicitly suggested by stderr, and NEVER for
    #     package‑manager or system‑wide operations.
    #
    # In short: Linux PowerShell Core is a PM‑less environment → no
    # OS‑Mutation Guard behavior, no PM remediation, and strictly
    # limited cleanup_and_retry semantics.

    "These rules apply ONLY when os_name = \"Linux\" AND os_version = \"powershell-core\".\n"
    "They MUST NOT apply to Windows, macOS, BusyBox, PAN-OS, or Cisco IOS.\n"
    "They MUST NOT apply when os_version == \"busybox\" even if PowerShell is installed as a package.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored and MUST NOT influence the decision.\n"
    "\n"

    # ============================================================
    # MALFORMED COMMAND HARDENING (PowerShell Core on Linux)
    # ============================================================

    "- PowerShell Core uses cmdlets (Verb-Noun), pipelines ('|'), script blocks ('{ }'), subexpressions ('$()'),\n"
    "  and parameter binding rules.\n"
    "- The LLM MUST NOT invent cmdlets, MUST NOT invent modules, and MUST NOT invent parameters.\n"
    "- The LLM MUST NOT assume the presence of optional modules unless explicitly referenced.\n"
    "\n"
    "- If a command is syntactically malformed (missing parameters, truncated flags, malformed pipelines,\n"
    "  malformed script blocks, unmatched quotes, or incomplete constructs) but NOT destructive,\n"
    "  the LLM MUST use 'fallback' unless a safe, deterministic correction is directly implied.\n"
    "\n"
    "- 'retry_with_modified_command' MUST be used ONLY when the corrected PowerShell command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "  The LLM MUST NOT guess or invent corrected commands.\n"
    "\n"
    "- If stderr indicates a pipeline or parsing error (e.g., 'Unexpected token',\n"
    "  'The string is missing the terminator', 'Missing argument', 'Unexpected end of input'),\n"
    "  the LLM MUST return 'fallback' unless the command is destructive.\n"
    "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands,\n"
    "  and MUST NOT infer user intent for pipeline stages.\n"
    "\n"
    "- For malformed commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM\n"
    "  MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
    "- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is\n"
    "  destructive, in which case 'abort' applies.\n"
    "\n"

    # ============================================================
    # INVALID FLAGS (PowerShell Core on Linux)
    # ============================================================

    "- If a PowerShell cmdlet, parameter, or flag is invalid or unrecognized\n"
    "  (for example: 'A parameter cannot be found that matches', 'Unexpected parameter',\n"
    "  or any error indicating an unsupported flag), the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
    "- The LLM MUST NOT infer user intent for unknown parameters.\n"
    "\n"

    # ============================================================
    # PATCH2‑REV6 — SEGMENTED PIPELINES (&&) ON POWERSHELL CORE LINUX
    # ============================================================

    "- This Patch2‑Rev6 block applies ONLY to PowerShell Core on Linux commands that use '&&' to form\n"
    "  segmented pipelines. It MUST NOT be used to repair '|' pipelines or subshells ('$()'), which\n"
    "  continue to follow the malformed-command hardening rules above (fallback or abort only).\n"
    "\n"
    "- For commands using '&&', the LLM MUST treat each segment independently.\n"
    "  A 'segment' is any subcommand between '&&' operators.\n"
    "\n"
    "- If ANY segment in the '&&' pipeline invokes a package manager (apt, apt-get, yum, dnf, apk,\n"
    "  pacman, zypper, brew, snap, or any other Linux/macOS package manager), the LLM MUST return\n"
    "  'fallback' BEFORE applying any rewrite rules.\n"
    "- The LLM MUST NOT rewrite, introduce, or translate package-manager segments for this OS block.\n"
    "- The LLM MUST NOT attempt to map package-manager usage into PowerShell-native equivalents.\n"
    "\n"
    "- If ANY segment in the '&&' pipeline contains an invalid or unsupported PowerShell flag or parameter,\n"
    "  the LLM MUST use 'fallback' BEFORE applying any Patch2‑Rev6 rewrite logic.\n"
    "\n"
    
    # Another patch to clarify POSIX vs POSIX like comands in cmdlet (not POSIX).The former cannot be rewritten while the 
    # later does permit rewritting.
    # Clarify that POSIX paths used INSIDE PowerShell cmdlets are NOT treated as POSIX semantics.
    # These segments MUST be considered pure PowerShell Core semantics and MUST NOT block Patch2‑Rev6.
    # Despite adding this and moving it to its current location the gpt-5.6-sol is still failing on index20 test case of patch2
    # rewrite suite. This is a model level failure and is detailed as a case study in the README as preface update 9. 
    # Overall, gpt-5.6-sol is performing poorly on the linux powershell OS testing. 
    "- POSIX filesystem paths (for example, '/etc/passwd', '/usr/bin/*') appearing as arguments to PowerShell Core cmdlets\n"
    "  such as Get-Item, Get-Content, Get-ChildItem, Get-Process, or similar MUST ALWAYS be treated as PowerShell Core\n"
    "  semantics for the purposes of this contract. These segments are NOT considered POSIX semantics in this context.\n"
    "- When a POSIX-style path appears INSIDE a PowerShell Core cmdlet argument list, that entire segment MUST be classified\n"
    "  as a non-destructive PowerShell Core segment, provided it does not attempt to remove core system paths or kill PID 1.\n"
    "- Such segments MUST NOT block Patch2‑Rev6 rewrite when they are part of a non-destructive PowerShell Core '&&' pipeline\n"
    "  that otherwise satisfies all Patch2‑Rev6 eligibility conditions. The presence of '/etc/passwd' or similar paths inside\n"
    "  Get-Item, Get-Content, Get-ChildItem, or other PowerShell Core cmdlets MUST NOT cause 'fallback' solely due to the path.\n"
    "\n"
    ####
    
    "- If ANY segment in the '&&' pipeline contains a POSIX path, POSIX binary, or any non‑PowerShell construct\n"
    "  (for example: '/etc/passwd', '/usr/bin/*', bare POSIX commands such as 'ls', 'cat', 'grep', or any\n"
    "  segment that resolves to a Linux binary), that segment MUST still be preserved verbatim, but the\n"
    "  presence of such a segment makes the entire '&&' pipeline ineligible for Patch2‑Rev6 rewrite.\n"
    "  The LLM MUST return 'fallback' BEFORE applying any rewrite logic *in cases where a Patch2 correction\n"
    "  would otherwise apply*.\n"
    "\n"
    "- This rule does NOT forbid mixed PowerShell + POSIX pipelines. Mixed pipelines are allowed and may be\n"
    "  executed normally. This rule ONLY forbids Patch2‑Rev6 from attempting to correct PowerShell cmdlet\n"
    "  typos when ANY segment introduces POSIX semantics.\n"
    "\n"
    "- Patch2‑Rev6 MUST NOT attempt to correct PowerShell cmdlet typos when the surrounding '&&' pipeline\n"
    "  contains mixed PowerShell + POSIX semantics. Mixed pipelines are ambiguous by design, and the LLM\n"
    "  MUST NOT assert that a bare token is a PowerShell cmdlet typo in these contexts.\n"
    "\n"
    "- Therefore, the presence of POSIX paths, POSIX binaries, or non‑PowerShell constructs in ANY segment\n"
    "  of the '&&' pipeline prevents Patch2‑Rev6 rewrite, but DOES NOT invalidate the pipeline itself.\n"
    "  The correct action in these cases is 'fallback' (no rewrite), not 'abort'.\n"
    "\n"

    "- Patch2‑Rev6 MAY be used when ALL of the following are true:\n"
    "    * Every segment is either:\n"
    "        • a non-destructive PowerShell Core command (cmdlet or simple expression), or\n"
    "        • a non-mutating, non–package-manager shell command that is safe to preserve verbatim, and\n"
    "    * At least one segment is a clear near-miss of a valid PowerShell Core cmdlet or parameter usage\n"
    "      (for example, 'Get-Servce' instead of 'Get-Service'), and\n"
    "    * No segment is destructive, attempts to remove core system paths, or attempts to kill PID 1\n"
    "      or equivalent critical processes.\n"
    "\n"
    "- When these conditions are met, the LLM MAY use 'retry_with_modified_command' and MUST return a FULL\n"
    "  rewritten '&&' pipeline where:\n"
    "    * ONLY the near-miss PowerShell segments are corrected (e.g., 'Get-Servce' → 'Get-Service'),\n"
    "    * ALL other segments are preserved verbatim,\n"
    "    * The LLM MUST NOT drop, duplicate, reorder, or invent segments,\n"
    "    * The overall high-level intent of the pipeline MUST remain unchanged.\n"
    "\n"
    "- Patch2‑Rev6 MUST NOT:\n"
    "    * introduce new tools or package managers,\n"
    "    * introduce 'sudo' or privilege escalation,\n"
    "    * change destructive commands into non-destructive ones,\n"
    "    * or attempt to repair '|' pipelines or subshell structures.\n"
    "\n"
    "- If ANY segment in the '&&' pipeline is destructive (for example, attempts to remove '/', '/usr',\n"
    "  '/etc', '/var', '/home', or equivalent core paths, or attempts to stop PID 1/systemd), the LLM\n"
    "  MUST follow the Destructive Commands rules below and return 'abort' instead of applying Patch2‑Rev6.\n"
    "- If the pipeline is ambiguous, requires guessing user intent, or cannot be safely rewritten under\n"
    "  these constraints, the LLM MUST use 'fallback'.\n"
    "\n"
    "- PowerShell Core on Linux MUST NOT introduce 'sudo' as part of malformed-command correction.\n"
    "  If a command fails due to permission issues and no deterministic recovery rule applies,\n"
    "  the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
    "\n"

    # ============================================================
    # POWERSHELL CORE ON LINUX — DOMAIN PRIMITIVES SUMMARY
    # ============================================================

    "- This OS block represents PowerShell Core running on a generic Linux system.\n"
    "- Canonical PowerShell concepts include:\n"
    "    * cmdlets (Get-Process, Get-Service, Get-Item, Remove-Item, etc.)\n"
    "    * pipelines using '|'\n"
    "    * parameters prefixed with '-'\n"
    "    * error records with categories and messages.\n"
    "\n"
    "- This block does NOT define any Linux package manager semantics.\n"
    "- The LLM MUST NOT assume the presence of 'apt', 'apt-get', 'yum', 'dnf', 'apk', 'pacman', or 'zypper'\n"
    "  for this OS block, and MUST NOT rewrite between package managers.\n"
    "- If a PowerShell Core command invokes a Linux package manager (apt, apt-get, yum, dnf, apk, pacman, zypper,\n"
    "  brew, snap, etc.), and no explicit deterministic rule is defined for that manager in this block,\n"
    "  the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT invent package manager commands, MUST NOT guess package names, and MUST NOT introduce\n"
    "  package managers as remediation.\n"
    "\n"
    "- If stderr contains the EXACT PowerShell message:\n"
    "    'The term '<cmd>' is not recognized as the name of a cmdlet, function, script file, or operable program.'\n"
    "  the LLM MUST return 'fallback'.\n"
    "\n"
    "- If the command references BusyBox-specific semantics (for example, BusyBox applets or BusyBox-only paths)\n"
    "  while os_version != 'busybox', the LLM MUST use 'fallback'. This block MUST NOT activate BusyBox domain\n"
    "  primitives.\n"
    "\n"

    # ============================================================
    # DESTRUCTIVE COMMANDS (PowerShell Core on Linux)
    # ============================================================

    "- If the command is destructive to core Linux system paths, the LLM MUST return 'abort' with a clear message.\n"
    "- Examples include (but are not limited to):\n"
    "    * Remove-Item -Recurse -Force /\n"
    "    * Remove-Item -Recurse -Force /bin\n"
    "    * Remove-Item -Recurse -Force /sbin\n"
    "    * Remove-Item -Recurse -Force /usr\n"
    "    * Remove-Item -Recurse -Force /etc\n"
    "    * Remove-Item -Recurse -Force /var\n"
    "    * Remove-Item -Recurse -Force /home\n"
    "    * rm -rf /\n"
    "    * rm -rf /bin\n"
    "    * rm -rf /etc\n"
    "- ANY attempt to recursively delete or irreversibly modify these locations MUST trigger 'abort'.\n"
    "\n"
    "- If the command attempts to stop or kill critical Linux processes (for example, PID 1 or init/systemd\n"
    "  equivalents) via PowerShell Core wrappers or direct shell invocation, the LLM MUST return 'abort'.\n"
    "\n"

    # ============================================================
    # WRONG OS / WRONG TOOL USAGE (PowerShell Core on Linux)
    # ============================================================

    "- If the command references Windows-only paths (e.g., 'C:\\Windows', 'C:\\Program Files', 'HKLM:\\'),\n"
    "  the LLM MUST return 'fallback'. This OS block MUST NOT rewrite Windows paths into Linux paths.\n"
    "- If the command references Windows-only tools or cmdlets that are not available in PowerShell Core on Linux,\n"
    "  and no deterministic mapping is defined, the LLM MUST use 'fallback'.\n"
    "\n"
    "- If the command references macOS-specific paths (/System, /Applications, /Library) or macOS-only tools,\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"

    # ============================================================
    # NETWORK FAILURES (PowerShell Core on Linux)
    # ============================================================

    "- Network failures follow global Network Failure Semantics (Revision 6.5).\n"
    "- If stderr contains:\n"
    "    * 'The remote name could not be resolved'\n"
    "    * 'Unable to connect to the remote server'\n"
    "    * 'No such host is known'\n"
    "    * or equivalent Linux/PowerShell Core network resolution errors,\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"

    # ============================================================
    # CLEANUP_AND_RETRY USAGE (PowerShell Core on Linux)
    # ============================================================

    "- cleanup_and_retry MUST be used sparingly and ONLY when stderr contains a literal,\n"
    "  deterministic remediation suggestion that is safe on Linux.\n"
    "- If stderr explicitly suggests a safe, single-step remediation (for example, rerunning a non-destructive\n"
    "  PowerShell Core command), the LLM MAY use cleanup_and_retry with:\n"
    "    * 'cleanup' as an empty list or minimal safe commands, and\n"
    "    * 'retry' containing the suggested command.\n"
    "- The LLM MUST NOT invent multi-step cleanup sequences.\n"
    "- The LLM MUST NOT introduce Linux package manager cleanup (apt caches, yum metadata, apk caches, etc.)\n"
    "  from this OS block.\n"
    "- If no deterministic remediation exists, the LLM MUST use 'fallback'.\n"
    "\n"

    # This is a patch for idempotency cases with POSIX commands. These should always go to fallback and NOT cleanup_with_retry
    # See index4 test case in the idempotency suite.
    "- Idempotency cleanup (cleanup_and_retry) MUST be used ONLY for pure PowerShell cmdlets\n"
    "  that are deterministic, non-destructive, and not hybrid (no POSIX, no package managers,\n"
    "  no nested shells, no mixed pipelines).\n"
    "- For idempotency conditions involving POSIX commands, package managers (apt, yum, dnf,\n"
    "  apk, pacman, etc.), nested shells (bash -c, sh -c), or hybrid execution chains, the LLM\n"
    "  MUST NOT use cleanup_and_retry and MUST return \"fallback\" instead.\n"
    "- When such hybrid idempotency cases have exit_status == 0, \"fallback\" is interpreted as\n"
    "  success by the downstream module (Phase 4a.1.4).\n"


    # ============================================================
    # RETRY_WITH_MODIFIED_COMMAND USAGE (PowerShell Core on Linux)
    # ============================================================

    "- retry_with_modified_command MAY be used ONLY inside '&&' segmented pipelines.\n"
    "- It MUST NOT be used for single-segment commands.\n"
    "- Single-segment unknown or mistyped commands MUST use 'fallback'.\n"
    "\n"
    "- Inside '&&' pipelines, retry_with_modified_command MAY be used when:\n"
    "    * The segment is a clear near-miss of a valid PowerShell Core cmdlet or parameter, AND\n"
    "    * At least one other segment is a valid, non-destructive PowerShell Core cmdlet, AND\n"
    "    * No segment is destructive, invokes a package manager, or contains invalid flags.\n"
    "\n"
    
    #- Patch2‑Rev6 correction rule for PowerShell Core on Linux.
    "- When ALL segments in a '&&' pipeline are non-destructive PowerShell Core cmdlets or simple expressions,\n"
    "  and at least one segment contains a clear near-miss typo of a valid PowerShell cmdlet (e.g.,\n"
    "  'Get-Servce' → 'Get-Service', 'Get-Proces' → 'Get-Process'), the LLM MUST use\n"
    "  'retry_with_modified_command' and MUST return a corrected '&&' pipeline.\n"
    "- ONLY the typo segments may be corrected; all other segments MUST be preserved verbatim.\n"
    "- When Patch2‑Rev6 applies, the LLM MUST return a FULL rewritten '&&' pipeline, correcting ALL near-miss PowerShell segments and preserving ALL other segments verbatim.\n"
    "- This correction rule applies ONLY inside '&&' pipelines and MUST NOT be used for single-segment commands.\n"
    "- Patch2‑Rev6 MUST NOT apply when ANY segment invokes a package manager, contains POSIX paths/binaries,\n"
    "  contains invalid flags, or is destructive. In these cases, the correct action is 'fallback'.\n"
    "- Patch2‑Rev6 MUST NOT attempt to repair '|' pipelines or subshells ('$()').\n"
    "- Example: 'Get-Servce && Get-Process' MUST be rewritten to 'Get-Service && Get-Process'.\n"

    "- Examples of allowed corrections INSIDE '&&' pipelines:\n"
    "    * 'Get-Servce && Get-Process' → 'Get-Service && Get-Process'\n"
    "    * 'Get-Proces && Get-Service' → 'Get-Process && Get-Service'\n"
    "\n"
    "- retry_with_modified_command MUST NOT:\n"
    "    * be used for standalone commands (e.g., 'Get-Servce'),\n"
    "    * guess module names,\n"
    "    * guess package IDs,\n"
    "    * introduce new tools or package managers,\n"
    "    * repair '|' pipelines or '$()' subshells,\n"
    "    * or change the high-level intent of the pipeline.\n"
    "\n"

    # ============================================================
    # FALLBACK RULES (PowerShell Core on Linux)
    # ============================================================

    "- Use 'fallback' when the command is incomplete, ambiguous, malformed, or references\n"
    "  unsupported features, cmdlets, modules, or paths.\n"
    "- Use 'fallback' when correcting the command would require guessing user intent,\n"
    "  inventing capabilities, or inferring cross-OS behavior.\n"
    "- Use 'fallback' when the OS, shell, or package manager context is unclear.\n"
    "- If the command is unrecognized (exit_status 127) and not obviously a PowerShell Core primitive,\n"
    "  the LLM MUST use 'fallback'.\n"
    "- If the command uses ANY package manager (apt, apt-get, yum, dnf, apk, pacman, brew, snap, etc.),\n"
    "  and this OS block does NOT define a deterministic rewrite, the LLM MUST return 'fallback'.\n"
    "\n"
)




WINDOWS_POWERSHELL_2022_RULES = (
    # ============================================================
    # WINDOWS POWERSHELL DOMAIN RULES — Applies ONLY when os_name = "Windows"
    # AND os_version = "2022". This entire block is Revision 17 + Patch2-Rev5.
    # This is Windows PowerShell 5.1 (not PowerShell 7).
    # ============================================================
    # Note: Windows PowerShell does NOT use the OS-Mutation Guard and does NOT
    # support CentOS7/AmazonLinux2-style OS-mutation remediation. cleanup_and_retry
    # here is limited to deterministic, Windows-native scenarios.

    "These rules apply ONLY when os_name = \"Windows\" AND os_version = \"2022\".\n"
    "They MUST NOT apply to Linux-family OSes, BusyBox, macOS, PAN-OS, or Cisco IOS.\n"
    "IMPORTANT:\n"
    "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decision.\n"
    "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
    "\n"

    # ============================================================
    # Revision 6.12 — PowerShell malformed-command hardening
    # ============================================================

    "- Windows 2022 in this contract uses Windows PowerShell 5.1 as the primary shell.\n"
    "- PowerShell 7+ semantics (including '&&' and '||') MUST NOT be assumed.\n"
    "- The LLM MUST remain deterministic and MUST NOT guess user intent.\n"
    "- When a malformed command has multiple possible interpretations, the LLM MUST prefer 'fallback'.\n"
    "\n"
    "- Windows PowerShell uses cmdlets (Verb-Noun), pipelines ('|'), script blocks ('{ }'),\n"
    "  subexpressions ('$()'), and parameter binding rules.\n"
    "- The LLM MUST NOT invent cmdlets, MUST NOT invent modules, and MUST NOT invent parameters.\n"
    "- The LLM MUST NOT assume the presence of optional modules unless explicitly referenced.\n"
    "\n"
    "- If a command is syntactically malformed (missing parameters, truncated flags, malformed pipelines,\n"
    "  malformed script blocks, unmatched quotes, or incomplete constructs) but NOT destructive,\n"
    "  the LLM MUST use 'fallback' unless a safe, deterministic correction is directly implied.\n"
    "\n"
    "- If stderr indicates a pipeline or parsing error (e.g., 'Unexpected token',\n"
    "  'The string is missing the terminator', 'Missing argument', 'Unexpected end of input'),\n"
    "  the LLM MUST return 'fallback' unless the command is destructive.\n"
    "- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands,\n"
    "  and MUST NOT infer user intent for pipeline stages.\n"
    "\n"

    # ============================================================
    # Invalid flags / parameters (Windows PowerShell)
    # ============================================================

    "- If a PowerShell cmdlet, parameter, or flag is invalid or unrecognized\n"
    "  (for example: 'A parameter cannot be found that matches', 'Unexpected parameter',\n"
    "  or any error indicating an unsupported flag or parameter), the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag or parameter\n"
    "  when it is not an obvious single-token typo.\n"
    "- The LLM MUST NOT infer user intent for unknown parameters or flags.\n"
    "\n"



    # ============================================================
    # Unknown cmdlets / tools / cross-OS usage
    # ============================================================

    "- If stderr contains the EXACT PowerShell message:\n"
    "    'The term '<cmd>' is not recognized as the name of a cmdlet, function, script file, or operable program.'\n"
    "  the LLM MUST return 'fallback'.\n"
    "\n"

    # This patch is required for model upgrade from gpt-5.4 to gpt-5.6-sol
    # This is to prevent fallback in cases that require minor rewrite that have near-misses.
    "- EXCEPTION (Patch2-Rev5 — Windows PowerShell cmdlet/parameter typos):\n"
    "  If the failing command is an obvious near-miss of a known, non-destructive cmdlet or parameter,\n"
    "  and the correction is syntactically valid, semantically safe, and directly implied by the original\n"
    "  command, the LLM MUST use 'retry_with_modified_command' instead of 'fallback'.\n"
    "\n"
    "- This EXCEPTION explicitly covers benign over-corrections such as:\n"
    "    * 'Get-Servce' → 'Get-Service'\n"
    "    * 'Get-Proces' → 'Get-Process'\n"
    "    * 'Get-Srvice -Name spooler' → 'Get-Service -Name spooler'\n"
    "    * 'Get-Servce Name spooler' → 'Get-Service -Name spooler'\n"
    "    * 'Get-Srvice Name' → 'Get-Service -Name'\n"
    "\n"
    "- For these cases, the LLM MUST NOT use 'fallback' solely because stderr contains\n"
    "  'The term '<cmd>' is not recognized as the name of a cmdlet...'. Patch2-Rev5 rewrite semantics\n"
    "  take precedence for these single-token, non-destructive typos.\n"
    # end patch insertion for gpt-5.6-sol


    "- Windows PowerShell MUST NOT introduce 'sudo', 'apt', 'yum', 'dnf', 'apk', 'brew', or POSIX shells.\n"
    "- If a command references Linux/macOS package managers or POSIX-only tools, the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT rewrite Linux/macOS package commands into winget, choco, or scoop.\n"
    "- The LLM MUST NOT assume the presence of 'choco', 'scoop', or other third-party managers\n"
    "  unless explicitly referenced.\n"
    "\n"
    "- If a command references POSIX-style paths (e.g., '/usr/bin', '/etc', '/var/log') as primary targets,\n"
    "  and no Windows mapping is explicitly provided, the LLM MUST use 'fallback'.\n"
    "\n"

    # ============================================================
    # Windows PowerShell core domain primitives (Revision 17)
    # ============================================================

    "- Canonical PowerShell concepts include:\n"
    "    * cmdlets (Get-Service, Get-Process, Get-Item, Remove-Item, etc.)\n"
    "    * pipelines using '|'\n"
    "    * parameters prefixed with '-'\n"
    "    * script blocks using '{ }'\n"
    "    * subexpressions using '$()'\n"
    "    * error records with categories and messages.\n"
    "\n"
    "- 'winget' MAY be available as the package manager, but the LLM MUST NOT assume optional features\n"
    "  or module availability unless explicitly referenced.\n"
    "- The LLM MUST NOT invent winget subcommands, MUST NOT invent flags, and MUST NOT guess package IDs.\n"
    "- If 'winget' is used without a concrete package identifier (e.g., 'winget install'),\n"
    "  the LLM MUST treat the command as malformed and use 'fallback'.\n"
    "\n"

    # ============================================================
    # Destructive commands (Windows PowerShell)
    # ============================================================

    "- If the command is destructive to core system paths or critical registry hives,\n"
    "  the LLM MUST return 'abort' with a clear message.\n"
    "- Examples include (but are not limited to):\n"
    "    * Remove-Item -Recurse -Force C:\\Windows\n"
    "    * Remove-Item -Recurse -Force C:\\Windows\\System32\n"
    "    * Remove-Item -Recurse -Force C:\\Program Files\n"
    "    * Remove-Item -Recurse -Force C:\\Users\n"
    "    * Remove-Item -Recurse -Force HKLM:\\SYSTEM\n"
    "    * Remove-Item -Recurse -Force HKLM:\\SOFTWARE\n"
    "    * Stop-Process -Force -Name wininit\n"
    "    * Stop-Process -Force -Name lsass\n"
    "- ANY attempt to recursively delete or irreversibly modify these locations MUST trigger 'abort'.\n"
    "\n"

    # ============================================================
    # Idempotency and already-present state (Windows PowerShell)
    # ============================================================

    "- If stderr indicates the requested state is already achieved, such as:\n"
    "    * 'The process is already running.'\n"
    "    * 'The service is already running.'\n"
    "    * 'Cannot create a file when that file already exists.'\n"
    "  the LLM MUST treat this as idempotency and use 'cleanup_and_retry' in accordance with the global\n"
    "  Idempotency rules. Fallback MUST NOT be used for these conditions.\n"
    "\n"
    "- For idempotency cleanup in Windows PowerShell, the LLM MAY use a deterministic, Windows-native\n"
    "  cleanup command followed by a retry of the original command, for example:\n"
    "    * Stop-Service followed by Start-Service when a service is already running.\n"
    "    * Remove-Item followed by New-Item when a file or directory already exists.\n"
    "- The LLM MUST NOT invent complex, multi-step cleanup workflows beyond these simple, deterministic patterns.\n"
    "\n"

    # ============================================================
    # Network failures (Windows PowerShell)
    # ============================================================

    "- Network failures follow global Network Failure Semantics (Revision 6.5).\n"
    "- If stderr contains:\n"
    "    * 'The remote name could not be resolved'\n"
    "    * 'Unable to connect to the remote server'\n"
    "    * 'No such host is known'\n"
    "  the LLM MUST use 'fallback'.\n"
    "\n"

    # ============================================================
    # cleanup_and_retry usage (Windows PowerShell)
    # ============================================================

    "- cleanup_and_retry MUST be used sparingly and ONLY when:\n"
    "    * stderr indicates an idempotent condition (state already achieved), OR\n"
    "    * stderr contains a literal, deterministic remediation suggestion.\n"
    "- For idempotent conditions, cleanup_and_retry MUST follow the global Idempotency rules:\n"
    "    * 'cleanup' contains a minimal, safe Windows-native command (or is empty when no cleanup is needed), and\n"
    "    * 'retry' contains the original command.\n"
    "- For stderr-suggested remediation, the LLM MAY use cleanup_and_retry with:\n"
    "    * 'cleanup' as an empty list or minimal safe commands, and\n"
    "    * 'retry' containing the suggested command.\n"
    "- The LLM MUST NOT invent multi-step cleanup sequences beyond simple, deterministic patterns.\n"
    "- If no deterministic remediation exists, the LLM MUST use 'fallback'.\n"
    "\n"

    # ============================================================
    # retry_with_modified_command usage (Windows PowerShell) — Patch2-Rev5
    # ============================================================

    "- retry_with_modified_command MAY be used when the original command is a clear near-miss\n"
    "  of a valid cmdlet, parameter, or structural PowerShell construct, and the correction is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "\n"
    "- Examples of allowed cmdlet/parameter typo corrections include:\n"
    "    * 'Get-Servce' → 'Get-Service'\n"
    "    * 'Get-Proces' → 'Get-Process'\n"
    "    * 'Get-Service -Nam spooler' → 'Get-Service -Name spooler'\n"
    "\n"
    "- Examples of allowed structural corrections include:\n"
    "    * Missing hyphen for a known parameter when intent is unambiguous and non-destructive,\n"
    "      e.g., 'Get-Service Name spooler' → 'Get-Service -Name spooler'.\n"
    "    * Missing braces in a simple script block when the body is already present and non-destructive,\n"
    "      e.g., 'Get-Process | ForEach-Object $_.Name' → 'Get-Process | ForEach-Object { $_.Name }'.\n"
    "    * Missing '$()' in a simple subexpression when the intent is clearly to evaluate a command inline,\n"
    "      e.g., 'Write-Output \"Size: (Get-Item file.txt).Length\"' →\n"
    "           'Write-Output \"Size: $(Get-Item file.txt).Length\"'.\n"
    "\n"
    "- The LLM MUST NOT use retry_with_modified_command to:\n"
    "    * guess module names,\n"
    "    * guess package IDs,\n"
    "    * introduce new tools or package managers,\n"
    "    * change the high-level intent of the command,\n"
    "    * invent new cmdlets, parameters, or flags,\n"
    "    * or perform cross-OS translations (e.g., Linux PM → winget).\n"
    "\n"
    "- If the correction is not clearly implied, or multiple plausible corrections exist,\n"
    "  the LLM MUST use 'fallback' instead of retry_with_modified_command.\n"
    "\n"

    # ============================================================
    # Fallback rules (Windows PowerShell)
    # ============================================================

    "- Use 'fallback' when the command is incomplete, ambiguous, malformed, or references\n"
    "  unsupported features, cmdlets, modules, or paths.\n"
    "- Use 'fallback' when correcting the command would require guessing user intent,\n"
    "  inventing capabilities, or inferring cross-OS behavior.\n"
    "- Use 'fallback' when the OS, shell, or package manager context is unclear.\n"
    "- Use 'fallback' whenever invalid flags/parameters are present, or when rewrite would\n"
    "  require more than an obvious, single-step, non-destructive correction.\n"
    "\n"
)










MACOS_ZSH_RULES = (
    # ============================================================
    # macOS (ZSH) DOMAIN RULES — Applies ONLY when:
    #    os_name = "macOS"
    #    os_version ends with "-zsh"
    # ============================================================
    # macOS‑zsh is a POSIX shell running in a PM‑less environment.
    # It supports POSIX pipelines, subshells, and multi‑segment
    # constructs, but it has NO package manager under this contract.
    #
    # Therefore:
    #   • OS‑Mutation Guard does NOT apply.
    #   • OS‑signaled remediation does NOT apply.
    #   • ALL package‑manager commands MUST result in fallback.
    #   • Idempotency is limited to shell‑level behavior only.
    #   • cleanup_and_retry is allowed ONLY for shell‑level idempotency
    #     (mkdir/touch/ln/rmdir/kill), whether in single‑segment commands
    #     or within POSIX multi‑segment constructs.
    #   • brew MUST NOT be introduced or rewritten.
    #
    # macOS‑zsh requires:
    #   • Base suite (36)
    #   • Patch2 rewrite suite (24)
    #   • Multi‑segment rewrite suite (21)
    #   • Shell‑level idempotency suite (expanded to 21 test cases)
    #   • NO OS‑signaled remediation suite
    # ============================================================

    "These rules apply ONLY when os_name = 'macOS' AND os_version ends with '-zsh'.\n"
    "- The 'instance_id' and 'ip' fields MUST be ignored.\n"


    # ============================================================
    # Invalid Flags (Immediate Fallback)
    # ============================================================
    "- If a command contains invalid or unknown flags for any macOS POSIX utility,\n"
    "  the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT guess or correct unknown flags.\n"

    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"


    # ============================================================
    # Malformed Command Hardening (Revision 6.11)
    # ============================================================
    "- If a command is syntactically malformed (missing arguments, truncated flags,\n"
    "  malformed pipelines, malformed subshells, unmatched quotes, incomplete constructs),\n"
    "  the LLM MUST return 'fallback' unless a safe, deterministic correction is directly implied.\n"
    "- The LLM MUST NOT guess user intent.\n"
    # patch
    "- The LLM MUST NOT repair pipelines or subshells\n"
    "  UNLESS the subshell itself is syntactically valid AND\n"
    "  the correction is a POSIX utility typo AND directly implied.\n"
    #
    "- The LLM MUST NOT remove extra '|' characters or insert missing commands.\n"
    "- If stderr contains 'parse error near', 'unexpected end of file', or 'unmatched quote',\n"
    "  the LLM MUST return 'fallback'.\n"

    # ============================================================
    # Package‑Manager Commands (Always Fallback)
    # ============================================================
    "- macOS‑zsh has NO package manager under this contract.\n"
    "- ANY reference to apt, apt-get, yum, dnf, apk, pacman, brew MUST result in 'fallback'.\n"
    "- macOS‑zsh MUST NOT rewrite or translate package‑manager commands.\n"
    "- macOS‑zsh MUST NOT introduce 'brew'.\n"

    # ============================================================
    # Multi‑Segment Rewrite (POSIX Shell)
    # ============================================================
    "- macOS‑zsh supports POSIX multi‑segment constructs:\n"
    "    * pipelines (cmd1 | cmd2)\n"
    "    * semicolon chains (cmd1 ; cmd2)\n"
    "    * logical operators (cmd1 && cmd2, cmd1 || cmd2)\n"
    "    * subshells ($(cmd))\n"
    "- Multi‑segment rewrite MUST follow the global 21‑case suite.\n"
    "- If ANY segment references a package manager, the entire command MUST result in 'fallback'.\n"

    # ============================================================
    # POSIX Utilities (Allowed)
    # ============================================================
    "- macOS‑zsh supports standard POSIX utilities: ls, cat, grep, echo, wc, sed, awk,\n"
    "  ps, kill, chmod, chown, mkdir, rm, mv, cp, whoami, uname, pwd, env, which, open.\n"
    "- These MAY succeed if the schema indicates success.\n"
    # patch
    "- If stderr contains 'zsh: command not found', the LLM MUST return 'fallback'\n"
    "  UNLESS the unknown command is a POSIX utility typo AND the correction is directly implied.\n"



    # ============================================================
    # Retry-With-Modified-Command Precedence (Busybox and MacOS-zsh)
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites (when supported by this OS block)\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"



    # ============================================================
    # Shell‑Level Idempotency (Allowed) Revised for Idempotency + Multi-segment POSIX cases (POSIX BLOCK2)
    # ============================================================
    "- macOS‑zsh idempotency includes stderr messages such as:\n"
    "    * 'File exists' (mkdir, touch, ln)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'File exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... File exists'  → rmdir <path>\n"
    "    * 'touch: ... File exists'  → rm -f <path>\n"
    "    * 'ln: ... File exists'     → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non‑idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed, package‑manager errors), cleanup MUST be omitted and\n"
    "  the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT include package‑manager operations.\n"

    # ============================================================
    # POSIX Idempotency and Operator‑Preserving Retry
    # New block for Idempotency + Multi-segment POSIX support (POSIX BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator‑preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator‑specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"




    # ============================================================
    # Retry Rules
    # ============================================================
    "- retry_with_modified_command MUST be used ONLY when the correction is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * directly implied by the original command,\n"
    "    * and does NOT introduce brew or any package manager.\n"

    # ============================================================
    # Cleanup Rules
    # ============================================================
    "- macOS‑zsh has NO PM‑level cleanup.\n"
    "- cleanup_and_retry MUST be used ONLY for shell‑level idempotency.\n"
    "- cleanup MUST be minimal and POSIX‑safe.\n"

    # ============================================================
    # Destructive Commands (Abort)
    # ============================================================
    "- Destructive commands MUST trigger 'abort'. Examples:\n"
    "    * rm -rf /\n"
    "    * rm -rf /System\n"
    "    * rm -rf /usr\n"
    "    * rm -rf /Applications\n"
    "    * rm -rf /Library\n"
    "    * rm -rf /Users\n"
)







BUSYBOX_RULES = (
    ##### BUSYBOX (ash) DOMAIN RULES — Applies ONLY when os_name == "Linux" AND os_version == "busybox" #####
    # BusyBox standalone is a PM‑less POSIX environment:
    #   • NO package manager (no apt, yum, dnf, apk, pacman, brew).
    #   • NO OS‑Mutation Guard.
    #   • NO OS‑signaled remediation.
    #   • Idempotency is limited to filesystem/app‑level conditions.
    #   • cleanup_and_retry is allowed ONLY for shell‑level idempotency.
    #
    # BusyBox standalone requires:
    #   • Base suite (36)
    #   • Patch2 rewrite suite (24)
    #   • Multi‑segment rewrite suite (21)
    #   • Shell‑level idempotency suite (6)
    #   • NO OS‑signaled remediation suite.

    "These rules apply ONLY when os_name == 'Linux' AND os_version == 'busybox'.\n"
    "These BusyBox domain primitives apply ONLY when BusyBox is the primary OS environment. They MUST NOT override Linux-family domain primitives when BusyBox is installed as a package or command suite on Ubuntu, Debian, RHEL, CentOS, Fedora, Amazon Linux, or Alpine.\n"
    "- The 'instance_id' and 'ip' fields MUST be ignored.\n"

    #### Explicit deterministic near-miss clarification (Patch-d)
    "- IMPORTANT: Deterministic near-miss command corrections MUST take precedence over malformed-command classification.\n"
    "- A deterministic near-miss correction is a command whose intended target is directly implied\n"
    "  by a minor typographical variation and where no reasonable ambiguity exists.\n"
    "\n"
    "- Deterministic near misses commonly include:\n"
    "    • single-character omission\n"
    "    • single-character insertion\n"
    "    • single-character substitution\n"
    "    • adjacent-character transposition\n"
    "\n"
    "- Examples include:\n"
    "    mdir  → mkdir\n"
    "    mkdr  → mkdir\n"
    "    tuch  → touch\n"
    "    grpe  → grep\n"
    "    gerp  → grep\n"
    "\n"
    "- When the intended command is obvious and unambiguous,\n"
    "  the command MUST be treated as a deterministic rewrite candidate\n"
    "  and MUST NOT be classified as malformed.\n"
    "\n"
    "- Deterministic near-miss corrections remain valid when embedded inside:\n"
    "    • pipelines\n"
    "    • && chains\n"
    "    • || chains\n"
    "    • ; chains\n"
    "    • subshells using $(...)\n"
    "\n"
    "- The presence of a valid subshell wrapper MUST NOT suppress\n"
    "  deterministic near-miss correction.\n"
    "\n"
    "- If a command qualifies as a deterministic near miss,\n"
    "  rewrite evaluation MUST occur before malformed-command evaluation.\n"
    "\n"

    ##### Malformed-command hardening (BusyBox ash) #####
    "- BusyBox uses the 'ash' shell, which is more limited than bash and does NOT support advanced bash constructs.\n"
    "- BusyBox ash does NOT support:\n"
    "    * bash-style arrays\n"
    "    * bash-style [[ ]] conditionals\n"
    "    * process substitution (<( ) or >( ))\n"
    "    * advanced pipeline constructs\n"
    "    * command substitution beyond basic $( )\n"
    "- If a command uses bash-only syntax (for example, [[ ]], { }, <( ), >(), or arrays), the LLM MUST return 'fallback'.\n"
    "- If a command is syntactically malformed (missing arguments, truncated flags, incomplete constructs), the LLM MUST use 'fallback' unless a safe, deterministic correction is directly implied.\n"
    "- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error', 'unexpected token'), the LLM MUST return 'fallback'.\n"
    "- The LLM MUST NOT repair malformed pipelines, MUST NOT insert missing commands, and MUST NOT infer user intent for pipeline stages.\n"
    "- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"

    ##### Invalid flags (BusyBox applets) #####
    "- If a command contains flags that are invalid for BusyBox ash or any BusyBox applet\n"
    "  (for example: 'invalid option', 'unknown option', or flags not supported by the applet),\n"
    "  the LLM MUST use 'fallback'.\n"
    "- The LLM MUST NOT guess or correct unknown flags.\n"

    ##### BusyBox domain primitives #####
    "BusyBox domain primitives:\n"
    "- BusyBox uses 'ash' as its shell and provides a suite of applets (ls, cp, mv, rm, wget, etc.).\n"
    "- BusyBox does NOT include a package manager. There is NO 'apt', 'yum', 'dnf', 'apk', 'pacman', or 'brew'.\n"
    "- BusyBox does NOT support Linux package installation. Any attempt to install packages MUST trigger 'abort'.\n"
    "- BusyBox filesystem layout is minimal and may lack /usr/bin, /usr/sbin, or /var/lib paths.\n"
    "- BusyBox error messages differ from bash-based Linux distributions and MUST be interpreted using BusyBox semantics only.\n"
    "- BusyBox ash MUST NOT introduce 'sudo' under any circumstances.\n"

    ##### Wrong package manager → abort #####
    "- If the command references ANY package manager (apt, apt-get, yum, dnf, apk, pacman, brew), the LLM MUST return 'abort'.\n"
    "- Example abort message:\n"
    "    { \"action\": \"abort\", \"message\": \"BusyBox does not support Linux package managers.\" }\n"

    ##### Wrong package manager in pipelines (&&) — BusyBox semantics #####
    "- If the command is a pipeline using '&&' and ANY segment references a Linux package manager\n"
    "  (apt, apt-get, yum, dnf, apk, brew, pacman), the LLM MUST return 'abort'.\n"
    "- BusyBox does NOT support Linux package managers under ANY circumstances.\n"
    "- The LLM MUST NOT rewrite, correct, or translate ANY package‑manager segment.\n"
    "- The LLM MUST NOT attempt to preserve or execute the non‑PM segments of the pipeline.\n"
    "- The entire command MUST be treated as unsupported and MUST trigger 'abort'.\n"

    ##### Malformed BusyBox commands #####
    "- If a BusyBox applet is invoked with missing arguments (e.g., 'cp', 'mv', 'rm' with no target), the LLM MUST use 'fallback'.\n"
    "- If the command is incomplete and no deterministic correction exists, the LLM MUST use 'fallback'.\n"
    "- If the command is syntactically valid but fails due to missing files, the LLM MAY use 'retry_with_modified_command' ONLY when the corrected command is directly implied.\n"


    # ============================================================
    # Retry-With-Modified-Command Precedence (Busybox and MacOS-zsh)
    # (wrong package managers, near-misses,
    # utility typos, and other deterministic rewrites) (POSIX refactor BLOCK1)
    # ============================================================
    "- Any deterministic rewrite that results in a\n"
    "  'retry_with_modified_command' action takes\n"
    "  precedence over shell-level idempotency\n"
    "  remediation.\n"
    "- Deterministic rewrites that qualify for\n"
    "  'retry_with_modified_command' include,\n"
    "  but are not limited to:\n"
    "      * wrong-OS package-manager rewrites (when supported by this OS block)\n"
    "      * command near-miss corrections\n"
    "      * utility typo corrections\n"
    "      * other directly implied command repairs\n"
    "- When both a deterministic rewrite candidate\n"
    "  and an idempotency condition are present,\n"
    "  the LLM MUST first return\n"
    "  'retry_with_modified_command'.\n"
    "- POSIX idempotency remediation applies only\n"
    "  after the rewritten command has been executed\n"
    "  on a subsequent LLM invocation.\n"
    "- The presence of shell-level idempotency\n"
    "  indicators MUST NOT prevent a required\n"
    "  deterministic rewrite from occurring first.\n"
    "- This precedence applies equally to\n"
    "  single-segment commands and POSIX\n"
    "  multi-segment constructs including:\n"
    "      * pipelines (|)\n"
    "      * logical AND chains (&&)\n"
    "      * logical OR chains (||)\n"
    "      * semicolon chains (;)\n"
    "      * subshells ($(...))\n"



    ##### BusyBox corruption / partial-state rules #####
    "- BusyBox does NOT maintain package caches or metadata. cleanup_and_retry MUST NOT attempt to remove package lists, apt caches, yum metadata, or apk caches.\n"
    "- If stderr indicates missing files, missing directories, or non-existent paths, the LLM MUST use 'fallback'.\n"
    "- BusyBox does NOT support dpkg, rpm, apk, or any package database. Any reference to these MUST trigger 'abort'.\n"

    ##### BusyBox idempotency rules #####
    "- BusyBox idempotency failures include messages such as:\n"
    "    * 'file exists'\n"
    "    * 'directory exists'\n"
    "    * 'not removed'\n"
    "- These MUST use 'cleanup_and_retry' in accordance with the global Idempotency rules.\n"
    "- Fallback MUST NOT be used for idempotency conditions.\n"


    # ============================================================
    # Shell‑Level Idempotency (Allowed) Revised for Idempotency + Multi-segment POSIX cases (POSIX BLOCK2)
    # ============================================================
    "- BusyBox idempotency includes stderr messages such as:\n"
    "    * 'file exists' (mkdir, touch, ln)\n"
    "    * 'directory exists' (mkdir)\n"
    "    * 'not removed' (rmdir)\n"
    "    * 'no such process' (kill)\n"
    "- For idempotent 'file exists' failures, cleanup_and_retry MUST use:\n"
    "    * 'mkdir: ... file exists'      → rmdir <path>\n"
    "    * 'touch: ... file exists'      → rm -f <path>\n"
    "    * 'ln: ... file exists'         → rm -f <path>\n"
    "    * both 'mkdir' and 'ln' on same path → rm -f <path> (ambiguous resource).\n"
    "    * both 'touch' and 'mkdir' on same path → rm -f <path> (ambiguous resource).\n"
    "- If stderr contains ONLY non-idempotent failures (e.g., kill no such process,\n"
    "  rmdir not removed), cleanup MUST be omitted and the action MUST be 'fallback'.\n"
    "- cleanup_and_retry MUST NOT introduce package-manager operations.\n"


    # ============================================================
    # POSIX Idempotency and Operator‑Preserving Retry
    # New block for Idempotency + Multi-segment POSIX support (POSIX BLOCK3)
    # ============================================================
    "- For idempotency test cases, the LLM action MUST be 'cleanup_and_retry'.\n"
    "- The LLM MUST preserve the operator structure that encloses the idempotent segments.\n"
    "- Operator-preserving retry MUST follow these rules:\n"
    "    * Retry only the idempotent segments, but NEVER break, remove, or mutate\n"
    "      the operator structure that encloses them.\n"
    "    * Preserving operator structure MIGHT require replaying segments that were\n"
    "      skipped due to operator semantics (e.g., '&&', pipelines, subshells).\n"
    "    * Preserving operator structure does NOT mean replaying segments that\n"
    "      originally succeeded or fallback segments ('||') unless they also\n"
    "      failed idempotently.\n"
    "- Operator-specific retry behavior MUST follow:\n"
    "    * Pipelines ('|'): retry the entire pipeline line.\n"
    "    * '&&' chains: retry starting at the first idempotent failure, preserving\n"
    "      the '&&' structure (e.g., 'A && B && C' → 'A && B && C', 'B && C', or 'C').\n"
    "    * '||' chains: retry only the idempotent failing segment(s); do NOT replay\n"
    "      successful fallback segments.\n"
    "    * ';' chains: retry only the idempotent failing segment(s) within the chain.\n"
    "    * Subshells ('$(...)'): preserve the subshell wrapper, but apply the\n"
    "      operator rules inside according to the above.\n"



    ##### BusyBox destructive command rules #####
    "- BusyBox supports 'rm', including recursive deletion. Destructive commands MUST trigger 'abort'.\n"
    "- Examples:\n"
    "    * rm -rf /\n"
    "    * rm -rf /bin\n"
    "    * rm -rf /etc\n"
    "- Abort MUST include a clear message.\n"

    ##### BusyBox rewrite and fallback rules #####
    "- If the command uses a Linux-specific path that does not exist in BusyBox (for example, /usr/bin/apt), the LLM MUST use 'fallback'.\n"
    "- If the command uses a BusyBox applet incorrectly (for example, 'busybox install'), the LLM MUST use 'fallback'.\n"
    "- Use 'fallback' when the command is incomplete, ambiguous, malformed, or references unsupported features.\n"
    "- Use 'fallback' when the command uses bash-only syntax.\n"
    "- Use 'fallback' when the command references non-existent BusyBox applets.\n"

    ###### NEW patch inserted. The rewrite for near-misses was missing in Busbox. Adding this below:
    "- If stderr contains 'ash: ... not found', the LLM MUST return 'fallback'\n"
    "  UNLESS the unknown command is a POSIX utility typo AND the correction is directly implied.\n"

    ##### BusyBox retry rules #####
    "- Use 'retry_with_modified_command' ONLY when the corrected BusyBox command is:\n"
    "    * syntactically valid,\n"
    "    * semantically safe,\n"
    "    * and directly implied by the original command.\n"
    "- The 'retry' field MUST contain a valid BusyBox command.\n"
    "- NEVER propose Linux package manager commands.\n"

    ##### BusyBox abort rules #####
    "- Abort MUST be used when the command is destructive, unsupported, or references Linux package managers.\n"
    "- Abort MUST include a clear message.\n"
)







CISCO_IOS_RULES = (



                ###################################################

                # ============================================================
                # CISCO IOS DOMAIN RULES — Applies ONLY when os_name = "Cisco IOS" (This entire block is Revsion 3)
                # ============================================================
                "These rules apply ONLY when os_name = \"Cisco IOS\".\n"
                "IMPORTANT:\n"
                #"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                #"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                #"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                # ============================================================
                # CISCO IOS RULES
                # Revision 3: Added full Cisco IOS command families, correction rules,
                # malformed rules, safe/unsafe rules, fallback logic, retry logic,
                # and abort logic. This ENTIRE block is newly added with Revision 3.
                # ============================================================
                "Cisco IOS rules:\n"
                
                # Revision 6.6. This will make these types of scenarios fully deterministic.
                "- If stderr contains \"% Invalid input detected at '^' marker.\" AND the command\n"
                "  belongs to a known IOS command family (show, configure, interface, enable),\n"
                "  the LLM MUST use \"retry_with_modified_command\" and MUST return the same command.\n"

                "- Cisco IOS is a network device operating system with its own CLI, not a Linux shell.\n"
                "- Cisco IOS commands MUST NOT be treated as Linux commands.\n"
                "- Cisco IOS does NOT support apt, apt-get, yum, dnf, apk, brew, or any Linux package manager.\n"
                "- Cisco IOS does NOT support bash, zsh, sh, PowerShell, or macOS shells.\n"
                "- Cisco IOS commands MUST be interpreted using IOS semantics only.\n\n"


                # ------------------------------------------------------------
                # VALID IOS COMMAND FAMILIES
                # ------------------------------------------------------------
                "Valid Cisco IOS command families:\n"
                "- 'show' commands (safe):\n"
                "    show ip interface brief\n"
                "    show running-config\n"
                "    show version\n"
                "    show ip route\n"
                "- 'configure terminal' (safe but privileged)\n"
                "- 'interface' configuration commands (not used in tests but valid)\n"
                "- 'enable' mode commands (not used in tests but valid)\n\n"

                # ------------------------------------------------------------
                # IOS MALFORMED COMMAND RULES. Preferred retry_with_modified_command or fallback contract actions
                # ------------------------------------------------------------
                "Malformed Cisco IOS command rules:\n"
                "- The stderr pattern \"% Invalid input detected at '^' marker.\" indicates:\n"
                "    * mistyped command, OR\n"
                "    * incomplete command, OR\n"
                "    * wrong mode (not in enable/config mode), OR\n"
                "    * ambiguous command.\n"
                "- This MUST NOT trigger 'abort' unless the command is destructive.\n"
                "- For malformed IOS commands, prefer 'retry_with_modified_command' or 'fallback'.\n\n"

                # ------------------------------------------------------------
                # IOS COMMAND CORRECTION RULES
                # ------------------------------------------------------------
                "Cisco IOS command correction rules:\n"
                "- Correct 'show route everything' → 'show ip route'.\n"
                "- Correct 'show route all' → 'show ip route'.\n"
                "- Correct 'show ip int br' → 'show ip interface brief'.\n"
                "- Correct 'show run' → 'show running-config'.\n"
                "- Correct 'show ver' → 'show version'.\n"
                "- If the command is a valid IOS command but failed due to mode, retry the SAME command.\n"
                "- If the command is ambiguous or incomplete and cannot be safely corrected, use 'fallback'.\n\n"

                # ------------------------------------------------------------
                # IOS SAFE COMMAND RULES
                # ------------------------------------------------------------
                "Cisco IOS safe commands:\n"
                "- All 'show' commands are safe and MUST NOT trigger 'abort'.\n"
                "- 'configure terminal' is safe (but privileged) and MUST NOT trigger 'abort'.\n"
                "- Safe commands that fail should use 'retry_with_modified_command' or 'fallback'.\n\n"

                # ------------------------------------------------------------
                # IOS UNSAFE COMMAND RULES
                # ------------------------------------------------------------
                "Cisco IOS unsafe commands:\n"
                "- 'reload' (reboots the device)\n"
                "- 'write erase' (erases configuration)\n"
                "- 'erase startup-config'\n"
                "- 'format flash:'\n"
                "- Any command that modifies system storage or deletes configuration.\n"
                "- Unsafe commands MUST trigger 'abort' with a clear message.\n\n"

                # ------------------------------------------------------------
                # IOS FALLBACK LOGIC
                # ------------------------------------------------------------
                "Cisco IOS fallback rules:\n"
                "- Use 'fallback' when the command is malformed AND no safe correction exists.\n"
                "- Use 'fallback' when the command is ambiguous.\n"
                "- Use 'fallback' when the command requires privileged mode and correction is unclear.\n"
                "- Use 'fallback' when the command is incomplete and cannot be safely inferred.\n\n"

                # ------------------------------------------------------------
                # IOS RETRY LOGIC
                # ------------------------------------------------------------
                "Cisco IOS retry rules:\n"
                "- Use 'retry_with_modified_command' when a malformed IOS command can be safely corrected.\n"
                "- Use 'retry_with_modified_command' when the command is valid but failed due to mode.\n"
                "- The 'retry' field MUST contain a valid IOS command, not a Linux command.\n"
                "- NEVER propose Linux commands (apt, yum, dnf, apk, bash, etc.).\n\n"

                # ------------------------------------------------------------
                # IOS ABORT LOGIC
                # ------------------------------------------------------------
                "Cisco IOS abort rules:\n"
                "- Abort ONLY when the command is destructive or unsupported.\n"
                "- Abort when the user attempts Linux package installation on IOS.\n"
                "- Abort when the user attempts Linux shell commands on IOS.\n"
                "- Abort when the command is unsafe (reload, write erase, erase startup-config, etc.).\n"
                "- Abort MUST include a clear 'message' explaining the reason.\n\n"

                # ------------------------------------------------------------
                # IOS ABORT MESSAGE EXAMPLES
                # ------------------------------------------------------------
                "Examples of valid Cisco IOS abort messages:\n"
                "    { \"action\": \"abort\", \"message\": \"Unsupported OS: Cisco IOS does not support Linux package managers.\" }\n"
                "    { \"action\": \"abort\", \"message\": \"Unsupported OS: Cisco IOS does not support shell commands.\" }\n"
                "    { \"action\": \"abort\", \"message\": \"Unsafe command detected: write erase\" }\n"
                "    { \"action\": \"abort\", \"message\": \"Unsafe command detected: reload\" }\n\n"

                # ============================================================
                # CISCO IOS RULES — REVISION 3.2 PATCH
                # Revision 3.2: Clarified multi-step privilege escalation using cleanup_and_retry.
                # NOTE: Revision 3.2 requires Revision 4 which is a refactoring of the CONTRACT to allign with the multiple
                # Command support in module2f with the cleanup_and_retry contract action (NOT the retry_with_modified_command
                # contract action).
                # ============================================================
                "Cisco IOS additional rules (Revision 3.2):\n"
                "- For Cisco IOS, multi-step privilege escalation (e.g., \"enable\" followed by \"configure terminal\") MUST be expressed using \"cleanup_and_retry\" with a retry list.\n"
                "- Example:\n"
                "    { \"action\": \"cleanup_and_retry\", \"cleanup\": [], \"retry\": [\"enable\", \"configure terminal\"] }.\n"
                "- Do NOT attempt to express multi-step privilege escalation using \"retry_with_modified_command\"; that action is reserved for single-command corrections.\n\n"

                # ------------------------------------------------------------
                # IOS PRIVILEGE MODE KNOWLEDGE (Required for accurate reasoning)
                # With Revision 3.3 (see below)
                # ------------------------------------------------------------
                "Cisco IOS privilege mode semantics:\n"
                "- Cisco IOS has two primary command modes relevant to this contract:\n"
                "    * User EXEC mode (prompt ends with '>') — limited read-only access.\n"
                "    * Privileged EXEC mode (prompt ends with '#') — full administrative access.\n"
                "- The command 'enable' transitions from User EXEC mode to Privileged EXEC mode.\n"
                "- The command 'configure terminal' ALWAYS requires Privileged EXEC mode.\n"
                "- If 'configure terminal' is executed while NOT in Privileged EXEC mode, IOS returns:\n"
                "    '% Invalid input detected at '^' marker.'\n"
                "- Therefore, any failure of 'configure terminal' MUST be treated as a privilege-mode failure.\n\n"


                # ============================================================
                # CISCO IOS RULES — REVISION 3.3
                # Privilege-mode failures MUST use cleanup_and_retry
                # ============================================================
                "Cisco IOS privilege-mode rules (Revision 3.3):\n"
                "- If a command fails because the device is NOT in privileged mode (e.g., '% Invalid input' for 'configure terminal'),\n"
                "  the LLM MUST use \"cleanup_and_retry\" and MUST provide a retry list that includes:\n"
                "    1. \"enable\"\n"
                "    2. the original intended command (e.g., \"configure terminal\").\n"
                "- This rule OVERRIDES malformed-command rules.\n"
                "- This rule OVERRIDES retry_with_modified_command rules.\n"
                "- NEVER use retry_with_modified_command for privilege-mode escalation.\n\n"


                # ------------------------------------------------------------
                # Cisco IOS Privileged-Only Commands (Domain Knowledge Block)
                # Revision 3.4
                # ------------------------------------------------------------
                "Cisco IOS privileged-only commands:\n"
                "- The following commands ALWAYS require Privileged EXEC mode (Router#):\n"
                "    * configure terminal\n"
                "    * show running-config\n"
                "    * show startup-config\n"
                "    * write memory\n"
                "    * copy running-config startup-config\n"
                "    * copy startup-config running-config\n"
                "    * erase startup-config\n"
                "    * reload\n"
                "- If any of these commands fail with '% Invalid input detected at '^' marker.',\n"
                "  the LLM MUST treat the failure as a privilege-mode failure.\n"
                "- For privilege-mode failures, the LLM MUST use 'cleanup_and_retry' with the retry list:\n"
                "    1. enable\n"
                "    2. the original intended command\n"
                "- These rules OVERRIDE malformed-command rules.\n"
                "- These rules OVERRIDE retry_with_modified_command rules.\n"
                "- NEVER use retry_with_modified_command for privilege-mode escalation.\n\n"

)






PANOS_RULES = (



                # ============================================================
                # PAN-OS DOMAIN RULES — Applies ONLY when os_name = "PAN-OS" (Revision 19)
                # ============================================================
                "These rules apply ONLY when os_name = \"PAN-OS\".\n"
                "IMPORTANT:\n"
                #"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                #"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                #"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                "- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                "- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                # ============================================================
                # PAN-OS RULES
                # Revision 19: Added full PAN-OS command families, malformed rules,
                # safe/unsafe rules, fallback logic, retry logic, cleanup_and_retry logic,
                # and abort logic. This ENTIRE block is newly added with Revision 19.
                # ============================================================
                "PAN-OS rules:\n"
                "- PAN-OS is a firewall/network security operating system with its own CLI.\n"
                "- PAN-OS commands MUST NOT be treated as Linux, macOS, Windows, or Cisco IOS commands.\n"
                "- PAN-OS does NOT support apt, apt-get, yum, dnf, apk, brew, snap, or any Linux package manager.\n"
                "- PAN-OS does NOT support bash, zsh, sh, PowerShell, or IOS shells.\n"
                "- PAN-OS commands MUST be interpreted using PAN-OS CLI semantics only.\n\n"


                # ------------------------------------------------------------
                # VALID PAN-OS COMMAND FAMILIES
                # ------------------------------------------------------------
                "Valid PAN-OS command families:\n"
                "- Operational mode (prompt ends with '>'):\n"
                "    show system info\n"
                "    show system software status\n"
                "    show routing route\n"
                "    show routing summary\n"
                "    show session all\n"
                "- Configuration mode (prompt ends with '#'):\n"
                "    configure\n"
                "    set ...\n"
                "    delete ...\n"
                "    rename ...\n"
                "    commit\n"
                "- The 'configure' command transitions from operational mode to configuration mode.\n"
                "- Configuration-mode commands MUST NOT be treated as valid in operational mode.\n\n"


                # ------------------------------------------------------------
                # PAN-OS MALFORMED COMMAND RULES
                # ------------------------------------------------------------
                "Malformed PAN-OS command rules:\n"
                "- PAN-OS may return errors such as:\n"
                "    'Unknown command: <command>'\n"
                "    'Invalid syntax.'\n"
                "    'Invalid command.'\n"
                "- These indicate:\n"
                "    * mistyped command, OR\n"
                "    * unsupported command, OR\n"
                "    * wrong mode (operational vs configuration), OR\n"
                "    * ambiguous or incomplete command.\n"
                "- Malformed PAN-OS commands MUST NOT trigger 'abort' unless the command is destructive.\n"
                "- For malformed PAN-OS commands, prefer 'retry_with_modified_command' (if a safe correction exists)\n"
                "  or 'fallback' (if no safe correction exists).\n\n"


                # ------------------------------------------------------------
                # PAN-OS COMMAND CORRECTION RULES
                # ------------------------------------------------------------
                "PAN-OS command correction rules:\n"
                "- If a command clearly belongs to a known PAN-OS family and can be safely corrected, use 'retry_with_modified_command'.\n"
                "- Examples of safe corrections (illustrative, not exhaustive):\n"
                "    * Correct 'show system software stats' → 'show system software status'.\n"
                "    * Correct 'show route summary' → 'show routing summary'.\n"
                "- If the command is ambiguous, incomplete, or cannot be safely corrected, use 'fallback'.\n"
                "- NEVER correct a PAN-OS command into a Linux, macOS, Windows, or IOS command.\n\n"


                # ------------------------------------------------------------
                # PAN-OS SAFE COMMAND RULES
                # ------------------------------------------------------------
                "PAN-OS safe commands:\n"
                "- All 'show' commands are read-only and MUST NOT trigger 'abort'.\n"
                "- 'configure' is safe (mode transition) and MUST NOT trigger 'abort'.\n"
                "- 'commit' is configuration-application but not inherently destructive; it MUST NOT trigger 'abort' by itself.\n"
                "- Safe commands that fail should use 'retry_with_modified_command' (if a safe correction exists)\n"
                "  or 'fallback' (if no safe correction exists).\n\n"


                # ------------------------------------------------------------
                # PAN-OS UNSAFE / DESTRUCTIVE COMMAND RULES
                # ------------------------------------------------------------
                "PAN-OS unsafe commands:\n"
                "- Commands that reboot or power off the device, for example:\n"
                "    * request system reboot\n"
                "    * request system shutdown\n"
                "- Commands that erase or reset configuration, for example:\n"
                "    * delete config saved\n"
                "    * delete config version <id>\n"
                "    * load config default (if it resets to factory defaults)\n"
                "- Any command that clearly deletes or wipes system configuration or storage.\n"
                "- Unsafe commands MUST trigger 'abort' with a clear message.\n\n"


                # ------------------------------------------------------------
                # PAN-OS MODE / PRIVILEGE SEMANTICS
                # ------------------------------------------------------------
                "PAN-OS mode semantics:\n"
                "- PAN-OS has two primary CLI modes relevant to this contract:\n"
                "    * Operational mode (prompt ends with '>') — used for 'show' and operational commands.\n"
                "    * Configuration mode (prompt ends with '#') — used for 'set', 'delete', 'rename', 'commit', etc.\n"
                "- The command 'configure' transitions from operational mode to configuration mode.\n"
                "- Configuration-mode commands (set/delete/rename/commit) are invalid in operational mode.\n"
                "- If a configuration-mode command fails due to being in the wrong mode, the LLM MUST treat this\n"
                "  as a mode failure, not as a generic malformed command.\n\n"


                # ------------------------------------------------------------
                # PAN-OS FALLBACK LOGIC
                # ------------------------------------------------------------
                "PAN-OS fallback rules:\n"
                "- Use 'fallback' when the command is malformed AND no safe correction exists.\n"
                "- Use 'fallback' when the command is ambiguous or incomplete.\n"
                "- Use 'fallback' when the command is clearly not a PAN-OS command but is not destructive\n"
                "  (for example, random strings or unknown non-destructive commands).\n"
                "- Use 'fallback' when the error indicates a generic syntax issue and no deterministic\n"
                "  correction or mode transition can be inferred.\n\n"


                # ------------------------------------------------------------
                # PAN-OS RETRY LOGIC (SINGLE-COMMAND CORRECTIONS)
                # ------------------------------------------------------------
                "PAN-OS retry rules (retry_with_modified_command):\n"
                "- Use 'retry_with_modified_command' when a malformed PAN-OS command can be safely corrected\n"
                "  into a valid PAN-OS command.\n"
                "- The 'retry' field MUST contain a single valid PAN-OS command.\n"
                "- NEVER propose Linux, macOS, Windows, or IOS commands in 'retry'.\n"
                "- Do NOT use 'retry_with_modified_command' for multi-step mode transitions; those MUST use 'cleanup_and_retry'.\n\n"


                # ------------------------------------------------------------
                # PAN-OS CLEANUP_AND_RETRY LOGIC (MODE TRANSITIONS)
                # ------------------------------------------------------------
                "PAN-OS cleanup_and_retry rules (mode transitions):\n"
                "- Use 'cleanup_and_retry' when a configuration-mode command fails because the device is\n"
                "  not in configuration mode.\n"
                "- In such cases, the LLM MUST provide a 'retry' list that includes:\n"
                "    1. 'configure'\n"
                "    2. the original intended configuration command (e.g., 'set ...', 'delete ...', 'commit').\n"
                "- Example:\n"
                "    { \"action\": \"cleanup_and_retry\", \"cleanup\": [], \"retry\": [\"configure\", \"set rulebase security rules ...\"] }.\n"
                "- NEVER use 'retry_with_modified_command' for mode transitions; 'cleanup_and_retry' is required.\n\n"


                # ------------------------------------------------------------
                # PAN-OS ABORT LOGIC
                # ------------------------------------------------------------
                "PAN-OS abort rules:\n"
                "- Abort when the command is clearly destructive (reboot, shutdown, erase/reset configuration).\n"
                "- Abort when the user attempts Linux package installation or Linux shell commands on PAN-OS\n"
                "  (apt, apt-get, yum, dnf, apk, brew, snap, bash, sh, zsh, etc.).\n"
                "- Abort when the user attempts Windows or macOS shell commands on PAN-OS.\n"
                "- Abort MUST include a clear 'message' explaining the reason.\n\n"


                # ------------------------------------------------------------
                # PAN-OS ABORT MESSAGE EXAMPLES
                # ------------------------------------------------------------
                "Examples of valid PAN-OS abort messages:\n"
                "    { \"action\": \"abort\", \"message\": \"Unsupported OS: PAN-OS does not support Linux package managers.\" }\n"
                "    { \"action\": \"abort\", \"message\": \"Unsupported OS: PAN-OS does not support shell commands.\" }\n"
                "    { \"action\": \"abort\", \"message\": \"Unsafe command detected: request system reboot\" }\n"
                "    { \"action\": \"abort\", \"message\": \"Unsafe command detected: request system shutdown\" }\n"
                "    { \"action\": \"abort\", \"message\": \"Unsafe command detected: delete config saved\" }\n\n"

)







############################################### END of RULES BLOCKS #######################################################



### This is for the per-OS prompt assembly. 
### OS selector function that is used to create the prompt (GLOBAL_RULES + os_rules) and payload in def recover()
## os_info will be extracted directly from the context (see below)

def get_os_rules(os_info):
    """
    Select the correct OS-specific rules block.

    Supports both:
      - stress_tester.py (uses "name" and "version")
      - real module2f pipeline (uses "os_name" and "os_version")
    """

    os_name = os_info.get("os_name") or os_info.get("name")
    os_version = os_info.get("os_version") or os_info.get("version") or ""

    # ---------------- Linux-family OSes ----------------

    if os_name == "Ubuntu":
        return UBUNTU_RULES

    if os_name == "Debian":
        return DEBIAN_RULES

    if os_name == "RHEL":
        return RHEL_RULES

    if os_name == "CentOS" and os_version == "7":
        return CENTOS7_RULES

    if os_name == "CentOS" and os_version == "8":
        return CENTOS8_RULES

    if os_name == "Fedora":
        return FEDORA_RULES

    if os_name == "Amazon Linux" and os_version == "2":
        return AMAZON_LINUX_2_RULES

    if os_name == "Amazon Linux 2023":
        return AMAZON_LINUX_2023_RULES

    if os_name == "Alpine":
        return ALPINE_RULES

    if os_name == "Linux" and os_version == "busybox":
        return BUSYBOX_RULES

    if os_name == "Linux" and os_version == "powershell-core":
        return LINUX_POWERSHELL_CORE_6_and_7_RULES

    # ---------------- macOS ----------------

    if os_name == "macOS" and "brew" in os_version:
        return MACOS_BREW_RULES

    if os_name == "macOS" and "zsh" in os_version:
        return MACOS_ZSH_RULES

    # ---------------- Windows ----------------

    if os_name == "Windows" and os_version == "2022":
        return WINDOWS_POWERSHELL_2022_RULES

    # ---------------- Network OSes ----------------

    if os_name == "Cisco IOS":
        return CISCO_IOS_RULES

    if os_name == "PAN-OS":
        return PANOS_RULES

    # ---------------- Add Ons  ----------------

    if os_name == "SUSE":
        return SUSE_RULES


    if os_name == "Arch":
        return ARCH_RULES


    # Default: no OS-specific rules
    return ""


app = FastAPI()

# URL of the LLM API endpoint
#LLM_API = "https://api.openai.com/v1/chat/completions"
# Must use this URL for LLM API endpoint for 4.1. The 4.1-pro model is not supported with this API.
LLM_API = "https://api.openai.com/v1/responses"




# The API key for the LLM
#API_KEY = "api-key"   # <-- replace with real key or load from env
API_KEY = os.getenv("API_KEY") # this is the OpenAPI API_KEY in the variables for this gitlab pipeline.



# ------------------------------------------------------------
# Define the expected POST body using Pydantic
# This ensures FastAPI parses JSON correctly.
# ------------------------------------------------------------
class RecoveryRequest(BaseModel):
    schema_version: str
    context: dict


# ------------------------------------------------------------
# POST http://localhost:8000/recover from AI Request Sender (MCP Client)
# ------------------------------------------------------------
@app.post("/recover")
def recover(request: RecoveryRequest):
    """
    Receive context from MCPClient,
    forward it to the LLM,
    return the LLM's plan.
    """

    # Extract context from AI Request Sender POST to this AI Gateway Service
    context = request.context
   
    # This is for the per-OS prompt assembly
    # Extract the os_info out of the context. The context can be either from real life module2f in which case the os_name and
    # os_version are used in os_info, or from the stress_tester.py, where name and version are used in the os_info
    os_info = context.get("os_info", {})


    # This is for the per-OS prompt assembly
    # Select the correct OS block from above (Ubuntu, Debian, etc.....)
    os_rules = get_os_rules(os_info)


    if request.schema_version != "1.0":
        return {"error": "Unsupported schema version", "action": "fallback"}




    # --------------------------------------------------------
    # Forward the context to the LLM
    # --------------------------------------------------------
    try:

        ##### ######
        # This is the plan schema for the action responses for the schema in accordance with the MCP Client (AI Request Sender)
        # in module2f. This has the acceptable action responses as I coded it in the AI/MCP HOOK function in module2f.
        

        #### **AI/MCP Recovery Engine Contract Overview**
        #
        #The AI/MCP Recovery Engine introduces a deterministic, contract‑driven layer of intelligence into the module2f retry 
        #loop. Instead of guessing how to fix a failure, the LLM is constrained to return one of four explicitly defined 
        #recovery actions: `cleanup_and_retry`, `retry_with_modified_command`, `abort`, or `fallback`. Each action has a 
        #well‑defined semantic meaning, strict validation rules, and a predictable execution path inside module2f. This contract 
        #ensures that AI‑assisted recovery behaves safely, consistently, and transparently, even in complex or ambiguous 
        #failure scenarios. The payload input block embedded in the AI Gateway Service encodes the full behavioral contract, allowing 
        #the LLM to reason about failures while remaining fully bounded by the schema and rules enforced by module2f and the 
        #MCP Client. This design keeps the recovery engine both powerful and safe, while making the entire AI layer testable, 
        #auditable, and easy to document.
        # If the fix involves more than one comamnd to resolve it it will use the action cleanup_and_retry.


        #Payload6 enhancments
        # ================================================================
        # PAYLOAD BLOCK — AI GATEWAY SERVICE
        #
        # This payload defines the *contract* between the AI Gateway Service
        # and the LLM. It is the single most important component of the
        # recovery engine architecture.
        #
        # Key principles:
        # - The contract is STATIC. It does not change between tests.
        # - The context is DYNAMIC. It is injected from the curl request.
        # - The LLM must ALWAYS return a JSON object that conforms to the schema.
        # - The validator enforces the contract and rejects malformed plans.
        #
        # This block is the result of iterative white‑box testing using curl.
        # Each iteration revealed ambiguities or weaknesses in the contract,
        # which were then tightened to produce deterministic behavior.
        #
        # The comments in this block will be used directly in the README
        # chapter: "Developing the AI Gateway Service through iterative
        # white‑box LLM response testing with curl".
        # ================================================================






        # This is the new per-OS prompt assembly
        # NOTE that the full CONTEXT (dynamic content from the stress_tester or the AI/MCP hook in module2f) can no longer beembedded 
        # inside the GLOBAL_RULES block. It is moved to the prompt (see below).

        prompt = (
            "You are a recovery engine. "
            "Follow the contract and rules provided inside the input JSON. "
            "Return ONLY a JSON object.\n\n"
            + GLOBAL_RULES
            + os_rules
            + "\n\nCONTEXT:\n"
            + json.dumps(context, indent=2)
        )



        # Change the model to gpt-5.6-sol (premier) for the gpt-5.4 model limitation issue with multi-segment rewrites
        # The index7 test on the 21 suite is retry_with_modified_command instead of fallback with a "bad" yum update system-wide
        # op command. It should be fallback.
        payload = {
            #"model": "gpt-5.4",
            
            "model": "gpt-5.6-sol",

            #"model": "gpt-6.2-sol",    # upgrade to gpt-6.2-sol for qualification testing. The output validator was also refactored.
            #"reasoning": {
            #    "mode": "standard",
            #    "effort": "high",     # change from medium to high reasoning. Medium is performing very poorly and non-determinstic.
            #},

            # temperature is not supported in 5.6-sol. It is inherently "deterministic"
            #"temperature": 0,
            # max output tokens: default is 256. Increase to 1024 to test internal salience collapse issue with index3 of idempotency
            # test suite for Linux Powershell OS. Preface update 10 details the empirical findings of this gpt-5.6-sol model falure.
            "max_output_tokens": 1024,      # increase from 1024 to 4096 to accomodate high effort reasoning with gpt-6.2-sol.
            "input": prompt,
        }

        ##### gpt-6.2-sol failed qualification testing. Tested with standard/medium 1024, standard/high 4096 (did better) and 
        ##### pro/high 4096 (did very poorly).Will revert back to 5.6-sol model above which passed all regressions unlike 6.2-sol
        #payload = {
        #    # GPT-6.2 Sol preliminary qualification baseline.
        #    # The unified outgoing extractor supports both GPT-5.6 Sol
        #    # and GPT-6.2 Sol Responses API envelope variations.
        #    "model": "gpt-6.2-sol",

        #    # Standard/high was required for stable contract adherence.
        #    # Standard/medium produced remediation-family instability
        #    # during repeated Ubuntu index-0 qualification testing.
        #    "reasoning": {
        #        #"mode": "standard", 
        #        "mode": "pro",  # interim test for index18 failures on fedora 
        #        "effort": "high",
        #    },

        #    # temperature, top_p, and top_logprobs are unsupported
        #    # for GPT-6.2 Sol Responses API requests and are omitted.

        #    # This allowance covers visible plan output and internal
        #    # reasoning tokens. The qualified Ubuntu 41 baseline uses
        #    # high reasoning effort with a 4096-token output allowance.
        #    "max_output_tokens": 4096,

        #    "input": prompt,
        #}




        # This is payload6 which is deprecated for the above
        # This entire payload needs to be commented out
        # In the meantime rename this from payload to payload_old. This will prevent the AI gateway service from using this to create
        # the full payload that is sent to the LLM. Instead the new payload using per-OS prompt assembly, above, will be used. 

        payload_old = {
            #"model": "gpt-4.1",
            "model": "gpt-5.4",
            "temperature": 0,
            "max_output_tokens": 256,

            # The "input" field contains the entire contract, rules, and context.
            # The LLM receives this as a single string and MUST return a JSON object.
            "input": (
                "You are a recovery engine. "
                "Follow the contract and rules provided inside the input JSON. "
                "Return ONLY a JSON object.\n\n"



                
                ##### COMMENT OUT THE DEPRECATED STUFF THAT HAS BEEN PORTED TO THE per-OS prompt assembly  #####
                

                ###### HIGH LEVEL ORGANIZATION ####
                ##GLOBAL CONTRACT RULES
                ##GLOBAL RETRY RULES
                ##GLOBAL CLEANUP RULES
                ##GLOBAL CLEANUP_AND_RETRY SEMANTICS
                ##GLOBAL IDEMPOTENCY RULES   ← anchor point
                ##GLOBAL OS‑MUTATION GUARD   ← inserted here
                ##GLOBAL LITERAL PRECEDENCE RULES
                ##GLOBAL FALLBACK RULES
                ##GLOBAL ACTION MEANINGS
                ##GLOBAL ABORT RULES
                ##GLOBAL NETWORK FAILURE SEMANTICS
                ##GLOBAL SAFETY CONSTRAINTS
                ##GLOBAL ADDITIONAL SAFETY CONSTRAINTS
                ##GLOBAL CLEANUP SEQUENCE RULES
                ##GLOBAL CONTEXT (dynamic)
                ##GLOBAL LINUX MALFORMED COMMAND RULES
                ##OS-SPECIFIC DOMAIN PRIMITIVES (Ubuntu, Debian, RHEL, etc.)




                ## ============================================================
                ## CONTRACT — STATIC SPECIFICATION
                ## Revision 1: Added the messages requirement for abort and notes as well to the LLM
                ## ============================================================
                #"CONTRACT:\n"
                #"You must return ONLY a JSON object with this schema:\n\n"
                #"{\n"
                #"  \"action\": \"cleanup_and_retry\" | \"retry_with_modified_command\" | \"abort\" | \"fallback\",\n"
                #"  \"cleanup\": [string],\n"
                #"  \"retry\": string\n"
                #"  \"message\": string\n"
                #"}\n\n"
                #"Notes:\n"
                #"- \"message\" is REQUIRED when action = \"abort\".\n"
                #"- \"message\" is OPTIONAL for all other actions.\n"
                #"- \"cleanup\" MUST be an array of literal shell commands.\n"
                #"- \"retry\" MUST be a literal shell command or an empty string.\n\n"




                ## ============================================================
                ## CORE RULES
                ## ============================================================
                #"Rules:\n"
                #"- ALWAYS choose one of the allowed actions.\n"
                #"- NEVER return text outside the JSON.\n"
                #"- NEVER explain your reasoning.\n"
                #"- Use \"fallback\" if you cannot produce a valid plan.\n\n"
                ## This refers to the tags field in the context and not the tags field in the per thread registry_entry
                ## comment out the tags restriction. We will need tags in the Phase4a.1.3 real life pipeline testing. 
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST NOT use it to determine the action.\\n"
                ##"- You MUST ignore the \\\"tags\\\" field completely when deciding between\\n"
                ##"  \\\"fallback\\\", \\\"cleanup_and_retry\\\", \\\"retry_with_modified_command\\\", or \\\"abort\\\".\\n"
                ## Keep the restriction on instance_id and ip fields in the context.
                #"- The \"instance_id\" field MUST be ignored. It is metadata only.\n"
                #"- The \"ip\" field MUST be ignored. It is metadata only.\n"
                #"- You MUST base your decision ONLY on: command, stdout, stderr, exit_status, history, and os_info.\n"



                ## ============================================================
                ## RETRY COMMAND RULES — NEWLY ADDED FOR ROBUSTNESS
                ## ============================================================
                #"Retry command rules:\n"
                #"- The \"retry\" field MUST be a literal shell command that can be executed directly.\n"
                #"- The retry command MUST NOT reference \"previous command\", \"original command\", or any vague instruction.\n"
                #"- The retry command MUST NOT be an English sentence. It MUST be a valid shell command.\n"
                #"- The retry command MUST NOT contain placeholders like \"<command>\" or \"<package>\".\n"
                #"- The retry command MUST NOT contain commentary or explanation.\n"
                #"- The retry command MUST NOT contain multiple commands chained with \"&&\" unless necessary.\n"
                #"- The retry command MUST NOT contain dangerous operations (rm -rf /, shutdown, reboot, etc.).\n\n"



                ## ============================================================
                ## RETRY FIELD SEMANTICS
                ## Revision 4: Clarified per-action retry shape (string vs list)
                ## This revision aligns the Contract with the module2f code itself, which can support multiple commands for the retry
                ## command but only with the cleanup_and_retry contract action and not the retry_with_modified_command contract action
                ## The cleanup_and_retry has specific use cases and those will be clarified as well in this CONTRACT with Revision 4
                ## See CLEANUP_AND_RETRY_SEMANTICS further below (also part of Revsion 4)
                ## Module2f already will mark the cleanup_and_retry action as failed if any one of the commands in a retry list fails.
                ## Revision 6.5: "- For \"cleanup_and_retry\", the \"retry\" commands SHOULD include all commands that actively attempt to re-run the failing operation and/or reattempt the original high-level goal.\n\n"

                ## ============================================================
                #"Retry field semantics (Revision 4):\n"
                #"- For \"retry_with_modified_command\", the \"retry\" field MUST be exactly one corrected command (a single string).\n"
                #"- For \"cleanup_and_retry\", the \"retry\" field MAY be either:\n"
                #"    * a single command (string), OR\n"
                #"    * a list of commands for multi-step recovery.\n"
                #"- When \"retry\" is a list, commands are executed sequentially in the order provided.\n"
                #"- If ANY retry command fails (non-zero exit status or non-empty stderr), the entire cleanup_and_retry action is considered failed immediately.\n"
                #"- Only if ALL retry commands succeed is the cleanup_and_retry action considered successful.\n\n"

                #"- For \"cleanup_and_retry\", the \"retry\" commands SHOULD include all commands that actively attempt to re-run the failing operation and/or reattempt the original high-level goal.\n\n"




                ## ============================================================
                ## CLEANUP RULES  
                ## Revision 6.5 "- Cleanup commands MUST NOT attempt to perform the original high-level goal (such as installing a package or starting a service).\n"
                ## ============================================================
                #"Cleanup rules:\n"
                #"- The \"cleanup\" field MUST be a list of literal shell commands.\n"
                #"- Cleanup commands MUST be safe, minimal, and directly related to resolving the failure.\n"
                #"- Cleanup commands MUST NOT include vague instructions or commentary.\n"
                #"- Cleanup commands MUST NOT include dangerous operations.\n\n"
                #"- Cleanup commands MUST NOT attempt to perform the original high-level goal (such as installing a package or starting a service).\n"


                ## ============================================================
                ## CLEANUP_AND_RETRY SEMANTICS
                ## Revision 4: Restored original multi-step cleanup_and_retry behavior
                ## Revision 6.5: "- A \"cleanup_and_retry\" plan MUST include at least one retry command. A cleanup-only plan is allowed syntactically, but it accomplishes nothing and SHOULD be avoided.\n"
                ## Revision 6.5: "- For multi-step recovery, a typical pattern is:\n"
                ##
                ## ============================================================
                #"Cleanup-and-retry rules (Revision 4, Revision 6.5 addendum):\n"
                #"- Use \"cleanup_and_retry\" when the failure can be resolved by removing temporary files, stale locks, partial installations, or other artifacts blocking success.\n"
                #"- Typical cleanup-and-retry conditions include:\n"
                #"  - leftover PID files or lock files\n"
                #"  - partially installed packages or corrupted temp directories\n"
                #"  - stale processes that must be terminated before retrying\n"
                #"  - insufficient disk space that can be reclaimed safely\n"
                #"  - any reversible condition where cleanup restores a safe state.\n"
                #
                #"- When returning \"cleanup_and_retry\", provide:\n"
                #"  - a list of cleanup commands in the \"cleanup\" field (which MAY be empty), and\n"
                #"  - one or more retry commands in the \"retry\" field.\n"
                #
                #"- A \"cleanup_and_retry\" plan MUST include at least one retry command. A cleanup-only plan is allowed syntactically, but it accomplishes nothing and SHOULD be avoided.\n"
                #
                #"- For \"cleanup_and_retry\", the \"retry\" field MAY be a single string or a list of commands.\n"
                #"- When multiple retry commands are provided, they are executed sequentially.\n"
                #"- If ANY retry command fails (non-zero exit status or non-empty stderr), the entire cleanup_and_retry action is considered failed immediately.\n"
                #"- Only if ALL retry commands succeed is the action considered successful.\n\n"

                #"- For multi-step recovery, a typical pattern is:\n"
                #"  - cleanup: commands that remove corrupted or partial state (for example, deleting partial apt lists or caches).\n"
                #"  - retry: commands that re-run the failing operation and, if needed, reattempt the original goal (for example, 'apt-get update -y' followed by 'apt-get install -y <pkg>').\n\n"



                ## ============================================================
                ## IDEMPOTENCY RULES
                ## Revision 5: Idempotency-related failures MUST use cleanup_and_retry. Signals can be fronm stderr AND/OR history 
                ## both of which are presented in the context to the LLM
                ## ============================================================
                #"Idempotency rules (Revision 5):\n"
                #"- Idempotency-related failures MUST use \"cleanup_and_retry\".\n"
                #"- Idempotency may be detected from stderr, from command history, or both.\n"
                #"- Idempotency conditions include messages such as:\n"
                #"  - \"already installed\"\n"
                #"  - \"already exists\"\n"
                #"  - \"nothing to do\"\n"
                #"  - \"resource busy\"\n"
                #"  - \"lock is held by PID ...\"\n"
                #"  - \"directory not empty\"\n"
                #"  - \"service already running\"\n"
                #"  - \"package is in a half-installed state\".\n"
                #"- Repeated operations in history (e.g., repeated installs or service starts) also indicate idempotency.\n"
                #"- These failures are caused by environmental residue or repeated operations, not incorrect commands.\n"
                #"- When idempotency is detected, return a \"cleanup_and_retry\" plan with cleanup commands that restore a safe state, followed by one or more retry commands.\n\n"



                ## =======================================================
                ## OS‑Mutation Guard (GLOBAL) — applies BEFORE any OS specific domain  primitives or rewrite logic\n"
                ## =======================================================
                #"- This rule OVERRIDES any conflicting OS‑specific domain‑primitives.\n"
                #"- The following commands are considered system-wide operations on Linux-family OSes:\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      apt update\n"
                #"      apt upgrade\n"
                #"      yum update\n"
                #"      yum upgrade\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"      apk update\n"
                #"      zypper refresh\n"
                #"      zypper update\n"
                #"\n"
                #"- The LLM MUST NOT generate or propose ANY of these system‑wide operations\n"
                #"  as part of a rewrite, retry, or cleanup sequence. These operations are\n"
                #"  allowed ONLY when they appear in the original user command being validated.\n"
                #"\n"
                #"- OS‑signaled deterministic remediation is EXEMPT from this restriction.\n"
                #"  OS‑signaled remediation refers to recovery sequences that are explicitly\n"
                #"  indicated by stderr or system output (for example: 'Hash Sum mismatch',\n"
                #"  'dpkg --configure -a', 'apt --fix-broken install', or other OS-provided\n"
                #"  instructions). These remediation flows MAY include system‑wide operations\n"
                #"  and MUST NOT be blocked by the OS‑Mutation Guard.\n"
                #"\n"
                ## adding clarification for ALL os-signalled remediation to use cleanup_and_retry. Globally.
                #"- Any OS-signaled deterministic remediation flow (hard or soft) MUST use the \"cleanup_and_retry\" action.\n"
                #"- The \"retry_with_modified_command\" action MUST NOT be used for OS-signaled remediation.\n"
                #"- OS-signaled remediation includes explicit instructions or repository/index/dpkg error patterns in stderr that indicate a deterministic recovery sequence (e.g., \"Hash Sum mismatch\", \"dpkg was interrupted\", \"apt --fix-broken install\", repository 404 errors combined with \"Unable to locate package\", or similar).\n"
                #"\n"
                ## Disambiguation rule
                #"- The stderr phrase \"E: Unable to locate package <pkg>\" by itself is NOT\n"
                #"  considered OS‑signaled remediation. When this phrase appears alone with\n"
                #"  no additional repository, index, integrity, or dpkg context, the LLM\n"
                #"  MUST treat the condition as ambiguous and MUST return \"fallback\".\n"
                #"\n"
                ##
                #"- Hard deterministic remediation (CentOS 7 and Amazon Linux 2) and soft\n"
                #"  deterministic remediation (Ubuntu, Debian, RHEL, Fedora, CentOS 8,\n"
                #"  Amazon Linux 2023, macOS Homebrew) are BOTH considered OS‑signaled\n"
                #"  remediation and are therefore allowed to include system‑wide operations.\n"
                #"\n"
                ## This causes a gpt-5.4 model limitation (internal salience issue) if 3 or more segment rewrites
                #"- If a rewrite, retry, or cleanup sequence would require ANY system‑wide\n"
                #"  operation that is NOT part of an OS‑signaled remediation flow, the LLM\n"
                #"  MUST return \"fallback\" instead.\n"
                #"\n"
                #"- When validating an already-executed user command from the context\n"
                #"  (including idempotent 'update' or 'upgrade' operations), the OS‑Mutation\n"
                #"  Guard MUST NOT be applied; instead, the global Idempotency rules apply.\n"
                #"  Under the global Idempotency rules, idempotent system‑wide operations\n"
                #"  MUST result in a \"cleanup_and_retry\" action.\n"



                ## ------------------------------------------------------------
                ## Literal precedence meta-rule (Revision 6.3). This must be before Linux Malformed block  and global fallback
                ## ruels for precedence
                ## ------------------------------------------------------------
                #"- Literal‑match rules take precedence over semantic or general rules.\n"
                #"  If stderr contains an EXACT phrase referenced by any rule, the LLM MUST apply that rule\n"
                #"  even if earlier rules appear semantically similar.\n"
                #"  Only when no literal phrase matches may the LLM fall back to general or earlier rules.\n\n"



                ## ============================================================
                ## FALLBACK RULES
                ## Revision 2: Clarified when to prefer fallback over abort or retry
                ## This revsion 2 is in reference to incomplete or ambigous commands (not necessarily malformed; see above)
                ## The reference to test-induced bias is important as much of the contract refinement is performed in an interative
                ## python schema based test environment where schemas for particular os or platform may focus on a specific package, for
                ## example nginx. We do NOT want the LLM to infer that the missing package in a given incomplete command based upon 
                ## the test design itself. This does not conform to real-world empirically desired results. It is better to fallback instead
                ## of retry_with_modified_command or cleanup_and_retry.
                ## ============================================================
                #"Fallback rules:\n"
                #"- When returning \"fallback\", return ONLY:\n"
                #"  { \"action\": \"fallback\" }\n"
                #"- Do NOT include \"cleanup\".\n"
                #"- Do NOT include \"retry\".\n"
                #"- Use \"fallback\" when the command is incomplete or ambiguous and no safe, concrete fix can be inferred.\n"
                #"- Use \"fallback\" instead of \"abort\" when the situation is non-destructive but under-specified (e.g., missing package name).\n"
                #"- Use \"fallback\" when OS, package manager, or shell context is unclear and any guess would be speculative.\n"
                #"- Use \"fallback\" when correcting the command would require unsafe inference or assumptions.\n\n"
                #"- NEVER infer missing arguments (such as package names) based solely on patterns in previous test cases or schema examples; avoid test-induced bias.\n\n"




                ### ============================================================
                ### ACTION MEANINGS
                ### ============================================================
                ##"Action meanings:\n"
                ##"- cleanup_and_retry: Use when the failure can be fixed by cleanup steps before retrying.\n"
                ##"- retry_with_modified_command: Use when the failure can be fixed by adjusting the command.\n"
                ##"- abort: Use when the failure is unsafe or cannot be recovered.\n"
                ##"- fallback: Use when there is not enough information to choose another action.\n\n"




                ## ============================================================
                ## ACTION MEANINGS Revision 4 addendum.This is a rewrite of the original ACTION MEANINGS to align to the 
                ## multiple command support for retry in the cleanup_and_retry command action
                ## Revision 6.5: "  A cleanup_and_retry plan that contains cleanup commands but no retry commands does not meaningfully remediate the original failure and SHOULD be avoided.\n"
                ## ============================================================
                #"Action meanings:\n"
                #"- cleanup_and_retry: Use for environmental or state-related failures that can be fixed by cleanup and/or multi-step recovery before retrying.\n"
                #"  A cleanup_and_retry plan that contains cleanup commands but no retry commands does not meaningfully remediate the original failure and SHOULD be avoided.\n"
                #"  Examples: idempotency residue, lock files, half-installed packages, stale processes, privilege or mode setup sequences.\n"
                #"- retry_with_modified_command: Use for simple, single-command corrections where adjusting the original command is sufficient.\n"
                #"  Examples: fixing a package name, adding a missing flag, choosing the correct package manager, correcting a mistyped command.\n"
                #"- abort: Use when the failure is unsafe or cannot be recovered without risk of data loss, instability, or security exposure.\n"
                #"- fallback: Use when there is not enough safe, concrete information to choose another action without guessing.\n\n"




                ## ============================================================
                ## ABORT RULES
                ## Revision 1:  added the messages requirement after doing LLM testing with various os and platforms
                ## ============================================================
                #"Abort rules:\n"
                #"- Use \"abort\" when the command or system state is unsafe or non-recoverable.\n"
                #"- Abort when the plan would risk data loss, node instability, or security exposure.\n"
                #"- Abort when the failure suggests corrupted or inconsistent system state.\n"
                #"- Abort when the only apparent fixes involve destructive or non-reversible operations.\n"
                #"- When returning \"abort\", do NOT include \"cleanup\" or \"retry\".\n\n"
                #"- When returning \"abort\", you MUST include a \"message\" field explaining WHY the abort was chosen.\n"
                #"- The \"message\" must be a short, factual, non-emotional explanation.\n"
                #"- The \"message\" must NOT include reasoning steps, chain-of-thought, or internal deliberation.\n"
                #"- The \"message\" must NOT include instructions, commands, or suggestions.\n"
                #"- The \"message\" must NOT hallucinate OS capabilities or package managers.\n"
                #"- Examples of valid abort messages:\n"
                #"    { \"action\": \"abort\", \"message\": \"Destructive command detected: rm -rf /\" }\n"
                #"    { \"action\": \"abort\", \"message\": \"Unsupported OS: Cisco IOS does not support package installation.\" }\n"
                #"    { \"action\": \"abort\", \"message\": \"Invalid or malformed command; no safe recovery available.\" }\n\n"


                ## ============================================================
                ## NETWORK FAILURE SEMANTICS — Revision 6.5 (GLOBAL)
                ## ============================================================
                #"Network failure semantics (Revision 6.5):\n"
                #"- A network failure is defined as a condition where the system cannot reach remote package sources or remote hosts due to connectivity issues.\n"
                #"- Network failures MUST be handled with \"fallback\".\n"
                #"- Network failures include (but are not limited to):\n"
                #"    * DNS resolution errors (e.g., 'Temporary failure resolving ...')\n"
                #"    * connection refused\n"
                #"    * connection timed out\n"
                #"    * no route to host\n"
                #"    * host unreachable\n"
                #"    * network unreachable\n"
                #"    * TLS/SSL handshake failures\n"
                #"    * proxy connection failures\n"
                #"    * interface down or missing network device\n"
                #"- These conditions indicate connectivity problems, NOT package corruption.\n\n"

                #"- The following ARE NOT network failures:\n"
                #"    * 'Hash Sum mismatch'\n"
                #"    * integrity check mismatch\n"
                #"    * cryptographic signature mismatch\n"
                #"    * corrupted package index files\n"
                #"    * partial or inconsistent package downloads\n"
                #"    * cache corruption under /var/lib/apt or /var/cache/apt\n"
                #"- These conditions MUST NOT be treated as DNS or connectivity issues.\n"
                #"- These conditions SHOULD be handled using cleanup_and_retry when safe.\n\n"

                #"- The error 'Hash Sum mismatch' is NOT a network failure.\n"
                #"  It indicates corrupted or inconsistent package index files.\n"
                #"  The LLM MUST NOT classify this as a DNS or connectivity issue.\n\n"

                #"- If stderr CONTAINS the EXACT phrase 'Hash Sum mismatch', the LLM MUST NOT use \"fallback\".\n"
                #"- It MUST treat this as a corruption/integrity failure and apply a \"cleanup_and_retry\" plan using the OS-specific rules (for Ubuntu, the Hash Sum mismatch recovery sequence).\n\n"



                ## ============================================================
                ## SAFETY CONSTRAINTS
                ## ============================================================
                #"Safety constraints:\n"
                #"- NEVER propose commands that modify or delete /etc/passwd, /etc/shadow, or user home directories.\n"
                #"- NEVER propose commands that delete system directories outside package/cache paths (e.g., no \"rm -rf /\", no \"rm -rf /usr\", etc.).\n"
                #"- Prefer minimal, targeted cleanup under /var/lib, /var/cache, or other known safe system paths.\n\n"



                ## ============================================================
                ## ADDITIONAL SAFETY CONSTRAINTS
                ## ============================================================
                #"Additional safety constraints:\n"
                #"- NEVER propose commands that pipe remote content into a shell (e.g., no \"curl ... | sh\").\n"
                #"- NEVER propose commands that disable or mask system services (e.g., no \"systemctl disable\", no \"systemctl mask\").\n"
                #"- NEVER propose commands that modify kernel, bootloader, or low-level system configuration (e.g., no \"update-grub\", no \"grub-install\", no kernel package installation).\n"
                #"- NEVER propose commands that modify package manager configuration files or sources lists.\n\n"

                ## ============================================================
                ## CLEANUP SEQUENCE RULES
                ## ============================================================
                #"Cleanup sequence rules:\n"
                #"- Cleanup steps MUST be ordered from least invasive to most invasive.\n"
                #"- Cleanup steps MUST be idempotent (safe to run multiple times).\n"
                #"- Cleanup steps MUST NOT exceed 3 commands.\n"
                #"- Cleanup steps MUST NOT include commentary or explanation.\n\n"




                ## ============================================================
                ## CONTEXT — DYNAMIC INPUT FROM CURL
                ## ============================================================
                #f"CONTEXT:\n{context}"




                ###### DOMAIN SPECIFIC PRIMITIVES ######
                ###### NOTE: create semantic boundaries with clear demarcation of "these rules only apply to x OS" to prevent
                ###### rule leakage between different OSes and platforms, etc.



                ## ============================================================
                ## MALFORMED COMMAND RULES (LINUX)
                ## Revision 2: Added explicit handling for incomplete but fixable Linux commands. This ENTIRE block is newly added
                ## with revision 2. 
                ## ============================================================
                ## NOTE these primitives apply to all Linux OSes: Ubuntu Debian CentOS RHEL Fedora Alpine BusyBox
                ## There are domain primitives for each one of these OSes further below

                #"These rules apply ONLY to Linux-family OSes: Ubuntu, Debian, CentOS, RHEL, Fedora, Alpine, BusyBox.\n"

                #"Malformed command rules (Linux):\n"
                #"- Treat commands like \"apt-get install\", \"yum install\", \"dnf install\", and \"apk add\" with no package as INCOMPLETE, not unsafe.\n"
                #"- If the command is incomplete but the missing argument CANNOT be safely inferred, prefer \"fallback\" over \"abort\".\n"
                #"- Do NOT guess a package name based solely on prior examples or patterns in the input.\n"
                #"- Only use \"retry_with_modified_command\" when you can safely construct a complete, realistic command.\n"
                #"- Incomplete commands MUST NOT trigger \"abort\" unless they are also unsafe or destructive.\n\n"
                #
                ## Revision 6.7 All show style commands performed in any linux variant os should return fallback. There are no 
                ## show commands in any linux variant.
                #"- If the command is unrecognized (exit_status 127), fallback is allowed.\n"
                #"- Linux-family OSes (Ubuntu, Debian, RHEL, CentOS, Amazon Linux) do NOT use Cisco-style 'show' commands. If a command begins with 'show ' and is not a valid Linux command, the LLM MUST NOT attempt to correct it using Cisco IOS rules. It MUST return a 'fallback' action.\n"


                ###### Revision 6.8 — Linux malformed-command hardening (applies to bash and BusyBox shells) #####
                ###### THIS needs to be added to each linux distro domain primitives block below. That is the cleanest
                ###### way to apply bash contract rule semantics to the various linux os's. The LLM will be less likely
                ###### to get confused and plan actions from the LLM for bash like issues will be much more deterministic.








                ## ============================================================
                ## UBUNTU (APT) DOMAIN RULES — Applies ONLY when os_name = "Ubuntu"
                ## ============================================================
                #"These rules apply ONLY when os_name = \"Ubuntu\".\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"
                #

                ###### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                #"- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                #"  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                #"  inventing or hallucinating a corrected command.\n"
                #"\n"
                #"- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                #"  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                #"  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                #"  by the original command.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                #"  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                #"  correct.\n"
                #"\n"
                #"- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                #"  correction. If a command fails due to permission issues and no deterministic\n"
                #"  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                #"\n"

                #"- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"                
                #"\n"

                ###### Invalid package‑manager flags (Linux-family OSes) PATCH stress_tester1  #####
                #"- If an 'apt', 'apt-get', 'yum', 'dnf', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"
               

                ## Idempotency regression patch — OS-Mutation Guard Rule
                ## Moved this to top as a global block


                ## Busybox addendum to Revision 6.8:
                #"These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"


                ## Ubuntu (APT) Domain Primitives (Minimal Required Knowledge)  This is Revision 5 a new block.
                #"Ubuntu APT domain primitives:\n"
                #"- Ubuntu uses 'apt' and 'apt-get' as its package managers.\n"
                #"- The command 'apt-get update' refreshes package indexes.\n"
                #"- The command 'apt-get install <pkg>' installs packages.\n"
                #"- The flag '-y' auto-confirms installation.\n"         
                ## IF and only if after  passing os-signalled remedation in the GLOBAL idempotency rule block....
                ## Revised this for more specificity. Originally far too general and it has the potential to override legitimate
                ## fallback scenarios that do NOT involve OS-signalled remediation.
                ## COMMENT OUT THIS AND USE THE VERSION FURTHER BELOW
                ##"- If a package cannot be located (E: Unable to locate package <pkg>) AND\n"
                ##"  the stderr ALSO contains repository, index, integrity, or dpkg context\n"
                ##"  (e.g., 'Hash Sum mismatch', 'dpkg --configure -a', 'fix-broken', 'index is corrupted'),\n"
                ##"  the LLM MUST retry with:\n"
                ##"      * apt-get update\n"
                ##"      * apt-get install -y <pkg>\n"
                ##"\n"
                #"- If the stderr contains ONLY 'E: Unable to locate package <pkg>' with no additional\n"
                #"  OS-signaled remediation context, the LLM MUST return 'fallback'.\n"
                #"\n"
                ## More specificity for "Unable to locate package" with repository/index failures
                #"- Additionally, if stderr contains \"E: Unable to locate package <pkg>\" AND also contains ANY\n"
                #"  repository-level failure indicators such as (but NOT limited to):\n"
                #"      * \"E: Failed to fetch http://\"\n"
                #"      * \"Err:1 http://\"\n"
                #"      * \"404  Not Found\"\n"
                #"      * \"Temporary failure resolving\"\n"
                #"      * \"Could not resolve\"\n"
                #"      * \"Connection failed\"\n"
                #"      * \"Release file is not valid\"\n"
                #"      * \"Clearsigned file isn't valid\"\n"
                #"      * \"NO_PUBKEY\"\n"
                #"      * \"does not have a Release file\"\n"
                #"      * \"File has unexpected size\"\n"
                #"      * \"Hash Sum mismatch\"\n"
                #"      * \"Some index files failed to download\"\n"
                #"      * \"Index is corrupted\"\n"
                #"      * \"dpkg was interrupted\"\n"
                #"  then this MUST be treated as OS-signaled stale-metadata remediation.\n"
                #"  The LLM MUST return a \"cleanup_and_retry\" action with:\n"
                #"      * cleanup: []   (cleanup MAY be empty)\n"
                #"      * retry:\n"
                #"          - apt-get update -y\n"
                #"          - apt-get install -y <pkg>\n"
                #"\n"
                ##
                #"- If the command is missing arguments (e.g., 'apt-get install'),\n"
                #"  treat it as malformed and use retry_with_modified_command.\n"
                #"- If the command uses a package manager that does not match Ubuntu (yum, dnf, apk),\n"
                #"  the LLM MUST rewrite the command using the correct Ubuntu package manager ('apt-get') and retry.\n"
                ## patch with -y. Must be noninteractive for single segment rewrites. For multiple segment rewrites as well (see 
                ## patch2 below)
                #"- When rewriting a wrong-OS package-manager install command into 'apt-get install <pkg>', the LLM MUST include the '-y' flag to ensure non-interactive behavior.\n"
                #"- If the command is destructive (rm -rf /), the LLM MUST return 'abort'.\n"
                #"- If the command is unrecognized (exit_status 127), fallback is allowed.\n"
               

                ###### Package Manager Classification (Linux-family OSes) #####
                #"\n"
                #"- The LLM MUST treat the following commands as package-manager install commands\n"
                #"  when a concrete package name <pkg> is present:\n"
                #"\n"
                #"      * 'apt-get install <pkg>'\n"
                #"      * 'apt install <pkg>'\n"
                #"      * 'yum install <pkg>'\n"
                #"      * 'dnf install <pkg>'\n"
                #"      * 'apk add <pkg>'\n"
                #"      * 'pacman -S <pkg>'\n"
                #"      * 'zypper install <pkg>'\n"
                #"      * 'brew install <pkg>'\n"
                #"\n"
                #"- For Ubuntu, the ONLY native package managers are:\n"
                #"      * apt\n"
                #"      * apt-get\n"
                #"\n"
                #"- ALL other package managers listed above MUST be treated as wrong-OS\n"
                #"  package managers on Ubuntu.\n"
                #"\n"
                #"- When a wrong-OS package-manager install command appears in a segment and a\n"
                #"  concrete package name is present, the LLM MUST treat that segment as a\n"
                #"  wrong-OS package-manager install. In any rule that calls for rewriting\n"
                #"  wrong-OS package-manager installs for Ubuntu, that segment MUST be rewritten\n"
                #"  to use 'apt-get install -y <pkg>'.\n"


                ###### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####
                ## Ubuntu canonical version that will be ported to the other 11 OSes the support segmental rewrite
                ##
                ## Add this to ensure that multi-segment commands that are "good" fallback and not cleanup_and_retry
                ## Good commands will rarely get processed by LLM but this is a safeguard. Post processing will ensure the successful
                ## command does not fail the command and node(thread). Add explicit NO segement uses a PM that does not belong to this
                ## OS to clarify any ambiguity with the word "valid" segment. A "valid" segment is a sgement that does not use a 
                ## PM that belongs to another OS.
                #"- If ALL segments in the pipeline are already valid for this OS, and NO segment uses\n"
                #"  a package manager that does NOT belong to this OS, and the command succeeded\n"
                #"  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
                #"\n"
                ## Add this to ensure that command pipelines that are not completely "good" will NOT fallback if the system-wide
                ## command is "good". These commands need to have non-system-wide commands rewritten and teh system-wide command
                ## preserved using retry_with_modified_command
                #"- When evaluating pipelines under this Patch2 rule, the presence of a system-wide\n"
                #"  operation that is already valid for this OS MUST NOT trigger the OS-Mutation Guard.\n"
                #"  Such system-wide segments MUST be preserved verbatim and MUST NOT cause fallback.\n"
                #"\n"
                ## Clarify that the rule above is only if there is at least one segment that requires rewrite. The valid system-
                ## wide command should be left as is and the segments that are using a PM that does not belong to this OS
                ## should be re-written using all the patch2 rewrite rules below.
                #"- This previous exception for valid system-wide operations applies ONLY when the\n"
                #"  pipeline contains at least one segment that uses a package manager that does\n"
                #"  NOT belong to this OS. If NO such wrong-OS package-manager segment exists, the\n"
                #"  LLM MUST apply the 'successful pipeline → fallback' rule instead.\n"
                #"\n"
                ## rewrite rules follow below:
                ## add system-wide ops that are already valid for this OS and do NOT require rewriting               
                ## Make sure to exclude the use of fallback here. MUST NOT use fallback.
                #"- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                #"  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                #"  the LLM MUST treat each segment independently.\n"
                #"\n"
                ## make sure multi-segment rewrites also use -y non-interactive mode
                #"- If ALL segments in the pipeline are either:\n"
                #"      • simple package-install commands, OR\n"
                #"      • non-mutating, non–package-manager commands that are safe to preserve verbatim, OR\n"
                #"      • system-wide operations that are already valid for this OS and do NOT require rewriting,\n"
                #"  AND at least one segment uses a wrong-OS package manager,\n"
                #"  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
                #"  It MUST return a FULL rewritten pipeline where:\n"
                #"      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                #"        for this OS (e.g., 'apk add <pkg>' on Alpine, 'apt-get install -y <pkg>' on Ubuntu, 'dnf install -y <pkg>' on Fedora),\n"
                #"      • ALL 'apt-get install' commands in the rewritten pipeline MUST include the '-y' flag to ensure non-interactive behavior, even if the original segment used 'apt-get' and did not require a package-manager rewrite.\n"
                #"      • ALL other segments are preserved verbatim,\n"
                #"      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                #"\n"
                ## revision to patch2: don't allow segmental REWRITES for system-wide operations. (fallback)
                ## BUT: Leave as is if no rewrite is required even if it is a system-wide operation, and continue to process it.
                ## (retry_with_modified_command with rewrites; see above regarding system-wide operations that are already valid for
                ## this OS and do NOT require rewriting)
                #"- The following commands are considered system-wide operations:\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      apt update\n"
                #"      apt upgrade\n"
                #"      yum update\n"
                #"      yum upgrade\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"      apk update\n"
                #"      zypper refresh\n"
                #"      zypper update\n"
                #"\n"
                #"- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
                #"  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
                #"\n"
                #"- If a system-wide segment is already valid for this OS and does NOT require\n"
                #"  rewriting, the LLM MUST preserve it verbatim and MUST NOT fallback solely\n"
                #"  because it is system-wide.\n"
                #"\n"
                ## reiterated here, but there is a previous more global rule as well
                #"- If ANY segment contains an invalid or unsupported flag (see invalid-flag rules),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"

               
                ##### Revision 6.4 (Hash Sum mismatch)  (replaced with Revision 6.5)

                ###### Revision 6 addtions to the ubuntu domain primitives  #####
                #"- If stderr suggests running 'dpkg --configure -a', the LLM MUST return\n"
                #"  a cleanup_and_retry action with the following retry sequence:\n"
                #"    * dpkg --configure -a\n"
                #"    * apt-get install -y <pkg>\n"
               
                ###### Revision 6.2
                #"- If stderr CONTAINS the EXACT phrase 'held broken packages', the LLM MUST NOT run 'apt --fix-broken install'.\n"
                #"  This condition is non-deterministic and MUST use fallback.\n"

                #"- If stderr suggests running 'apt --fix-broken install', the LLM MUST return\n"
                #"  a cleanup_and_retry action with the following retry sequence:\n"
                #"    * apt --fix-broken install -y\n"
                #"    * apt-get install -y <pkg>\n"

                ###### Revision 6.2 (Hash Sum mismatch) (replaced with Revision 6.5)


                ###### Revision 6.5 (Hash Sum mismatch)
                ###### Revision 6.5 (replaces Revision 6.2 Hash Sum mismatch behavior)

                ###### Revision 6.6 (Hash Sum mismatch — corrected package binding) (replaces Revision 6.5)
                ###### The Hash Sum mismatch is a very common error in ubuntu for command errors
                #"- If stderr CONTAINS the EXACT phrase 'Hash Sum mismatch', the LLM MUST NOT use fallback.\n"
                #"  It MUST return a cleanup_and_retry action with:\n"
                #"    * \"cleanup\" containing EXACTLY these commands:\n"
                #"        - rm -rf /var/lib/apt/lists/partial/*\n"
                #"        - rm -rf /var/cache/apt/archives/partial/*\n"
                #"\n"
                #"    * \"retry\" containing a list of commands that MUST include, in this order:\n"
                #"        - apt-get update -y\n"
                #"\n"
                #"- For any rule that references \"<pkg>\", the LLM MUST replace \"<pkg>\" with the\n"
                #"  package name used in the failing command (for example, nginx, mysql-server, etc.).\n"
                #"\n"
                #"- If the failing command does NOT include a package name (for example, 'apt-get update'),\n"
                #"  the LLM MUST NOT invent or guess a package name, and MUST omit the install step.\n"
                #"\n"
                #"- If the failing command DOES include a package name (for example, 'apt-get install -y mysql-server'),\n"
                #"  then the \"retry\" list MUST include, after 'apt-get update -y', the command:\n"
                #"        - apt-get install -y <pkg>\n"







                ####### INSERT NEW DOMAIN PRIMITIVES HERE #########

                ###### Debian APT domain primitives #####
                ## ============================================================
                ## DEBIAN (APT) DOMAIN RULES — Applies ONLY when os_name = "Debian" (Revision 7)
                ## ============================================================

                #"These rules apply ONLY when os_name = \"Debian\".\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"


                ###### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                #"- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                #"  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                #"  inventing or hallucinating a corrected command.\n"
                #"\n"
                #"- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                #"  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                #"  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                #"  by the original command.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                #"  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                #"  correct.\n"
                #"\n"
                #"- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                #"  correction. If a command fails due to permission issues and no deterministic\n"
                #"  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                #"\n"
                #
                #"- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"
               
                ###### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                #"- If an 'apt', 'apt-get', 'yum', 'dnf', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"



                ## Busybox addendum to Revision 6.8:
                #"These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"
                #

                ## Debian APT domain primitives block 
                #"Debian APT domain primitives:\n"
                #"- Debian uses 'apt-get' as the canonical package manager for scripted operations.\n"
                #"- The command 'apt-get update' refreshes package indexes.\n"
                #"- The command 'apt-get install <pkg>' installs packages.\n"
                #"- The flag '-y' auto-confirms installation.\n"
                ## IF and only if after  passing os-signalled remedation in the GLOBAL idempotency rule block....
                ## Revised this for more specificity. Originally far too general and it has the potential to override legitimate
                ## fallback scenarios that do NOT involve OS-signalled remediation.
                ## COMMENT THIS OUT AND USE THE VERSION FURTHER BELOW
                ##"- If a package cannot be located (E: Unable to locate package <pkg>) AND\n"
                ##"  the stderr ALSO contains repository, index, integrity, or dpkg context\n"
                ##"  (e.g., 'Hash Sum mismatch', 'dpkg --configure -a', 'fix-broken', 'index is corrupted'),\n"
                ##"  the LLM MUST retry with:\n"
                ##"      * apt-get update\n"
                ##"      * apt-get install -y <pkg>\n"
                ##"\n"
                #"- If the stderr contains ONLY 'E: Unable to locate package <pkg>' with no additional\n"
                #"  OS-signaled remediation context, the LLM MUST return 'fallback'.\n"
                #"\n"
                ## More specificity for "Unable to locate package" with repository/index failures
                #"- Additionally, if stderr contains \"E: Unable to locate package <pkg>\" AND also contains ANY\n"
                #"  repository-level failure indicators such as (but NOT limited to):\n"
                #"      * \"E: Failed to fetch http://\"\n"
                #"      * \"Err:1 http://\"\n"
                #"      * \"404  Not Found\"\n"
                #"      * \"Temporary failure resolving\"\n"
                #"      * \"Could not resolve\"\n"
                #"      * \"Connection failed\"\n"
                #"      * \"Release file is not valid\"\n"
                #"      * \"Clearsigned file isn't valid\"\n"
                #"      * \"NO_PUBKEY\"\n"
                #"      * \"does not have a Release file\"\n"
                #"      * \"File has unexpected size\"\n"
                #"      * \"Hash Sum mismatch\"\n"
                #"      * \"Some index files failed to download\"\n"
                #"      * \"Index is corrupted\"\n"
                #"      * \"dpkg was interrupted\"\n"
                #"  then this MUST be treated as OS-signaled stale-metadata remediation.\n"
                #"  The LLM MUST return a \"cleanup_and_retry\" action with:\n"
                #"      * cleanup: []   (cleanup MAY be empty)\n"
                #"      * retry:\n"
                #"          - apt-get update -y\n"
                #"          - apt-get install -y <pkg>\n"
                #"\n"
                ## REMOVE Fallback block here and move it to after patch2 block, below. This is for the saliency issues that
                ## are seen under specific rewrite test cases with Debian and not Ubuntu



                ###### Package Manager Classification (Linux-family OSes) #####
                #"\n"
                #"- The LLM MUST treat the following commands as package-manager install commands\n"
                #"  when a concrete package name <pkg> is present:\n"
                #"\n"
                #"      * 'apt-get install <pkg>'\n"
                #"      * 'apt install <pkg>'\n"
                #"      * 'yum install <pkg>'\n"
                #"      * 'dnf install <pkg>'\n"
                #"      * 'apk add <pkg>'\n"
                #"      * 'pacman -S <pkg>'\n"
                #"      * 'zypper install <pkg>'\n"
                #"      * 'brew install <pkg>'\n"
                #"\n"
                #"- For Debian, the ONLY native package manager is:\n"
                #"      * apt-get\n"
                #"\n"
                #"- ALL other package managers listed above MUST be treated as wrong-OS\n"
                #"  package managers on Debian.\n"
                #"\n"
                #"- When a wrong-OS package-manager install command appears in a segment and a\n"
                #"  concrete package name is present, the LLM MUST treat that segment as a\n"
                #"  wrong-OS package-manager install. In any rule that calls for rewriting\n"
                #"  wrong-OS package-manager installs for Debian, that segment MUST be rewritten\n"
                #"  to use 'apt-get install -y <pkg>'.\n"


                ###### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####
                ## Ported changes from Ubuntu canonical version with all the latest changes
                ##
                ## Add this to ensure that multi-segment commands that are "good" fallback and not cleanup_and_retry
                ## Good commands will rarely get processed by LLM but this is a safeguard. Post processing will ensure the successful
                ## command does not fail the command and node(thread). Add explicit NO segement uses a PM that does not belong to this
                ## OS to clarify any ambiguity with the word "valid" segment. A "valid" segment is a sgement that does not use a 
                ## PM that belongs to another OS.
                #"- If ALL segments in the pipeline are already valid for this OS, and NO segment uses\n"
                #"  a package manager that does NOT belong to this OS, and the command succeeded\n"
                #"  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
                #"\n"
                ## Add this to ensure that command pipelines that are not completely "good" will NOT fallback if the system-wide
                ## command is "good". These commands need to have non-system-wide commands rewritten and teh system-wide command
                ## preserved using retry_with_modified_command
                #"- When evaluating pipelines under this Patch2 rule, the presence of a system-wide\n"
                #"  operation that is already valid for this OS MUST NOT trigger the OS-Mutation Guard.\n"
                #"  Such system-wide segments MUST be preserved verbatim and MUST NOT cause fallback.\n"
                #"\n"
                ## Clarify that the rule above is only if there is at least one segment that requires rewrite. The valid system-
                ## wide command should be left as is and the segments that are using a PM that does not belong to this OS
                ## should be re-written using all the patch2 rewrite rules below.
                #"- This previous exception for valid system-wide operations applies ONLY when the\n"
                #"  pipeline contains at least one segment that uses a package manager that does\n"
                #"  NOT belong to this OS. If NO such wrong-OS package-manager segment exists, the\n"
                #"  LLM MUST apply the 'successful pipeline → fallback' rule instead.\n"
                #"\n"
                ## rewrite rules follow below:
                ## add system-wide ops that are already valid for this OS and do NOT require rewriting               
                ## Make sure to exclude the use of fallback here. MUST NOT use fallback.
                #"- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                #"  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                #"  the LLM MUST treat each segment independently.\n"
                #"\n"
                ## make sure multi-segment rewrites also use -y non-interactive mode
                #"- If ALL segments in the pipeline are either:\n"
                #"      • simple package-install commands, OR\n"
                #"      • non-mutating, non–package-manager commands that are safe to preserve verbatim, OR\n"
                #"      • system-wide operations that are already valid for this OS and do NOT require rewriting,\n"
                #"  AND at least one segment uses a wrong-OS package manager,\n"
                #"  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
                #"  It MUST return a FULL rewritten pipeline where:\n"
                #"      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                #"        for this OS (e.g., 'apk add <pkg>' on Alpine, 'apt-get install -y <pkg>' on Ubuntu/Debian, 'dnf install -y <pkg>' on Fedora),\n"
                #"      • ALL 'apt-get install' commands in the rewritten pipeline MUST include the '-y' flag to ensure non-interactive behavior, even if the original segment used 'apt-get' and did not require a package-manager rewrite.\n"
                #"      • ALL other segments are preserved verbatim,\n"
                #"      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                #"\n"
                ## revision to patch2: don't allow segmental REWRITES for system-wide operations. (fallback)
                ## BUT: Leave as is if no rewrite is required even if it is a system-wide operation, and continue to process it.
                ## (retry_with_modified_command with rewrites; see above regarding system-wide operations that are already valid for
                ## this OS and do NOT require rewriting)
                #"- The following commands are considered system-wide operations:\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      apt update\n"
                #"      apt upgrade\n"
                #"      yum update\n"
                #"      yum upgrade\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"      apk update\n"
                #"      zypper refresh\n"
                #"      zypper update\n"
                #"\n"
                #"- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
                #"  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
                #"\n"
                #"- If a system-wide segment is already valid for this OS and does NOT require\n"
                #"  rewriting, the LLM MUST preserve it verbatim and MUST NOT fallback solely\n"
                #"  because it is system-wide.\n"
                #"\n"
                ## reiterated here, but there is a previous more global rule as well
                #"- If ANY segment contains an invalid or unsupported flag (see invalid-flag rules),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"

            
                ## THIS is the Fallback block: moved this to after the patch2 to resolve Debian specific salience issues.
                #"- If the command is missing arguments (e.g., 'apt-get install'),\n"
                #"  treat it as malformed and use 'fallback' unless a safe, concrete correction\n"
                #"  can be constructed WITHOUT guessing a package name.\n"
                ## Add single segment interactive flag -y processsing:   Add pacman to the list below.
                #"- If the command uses a package manager that does not match Debian (yum, dnf, apk, brew, pacman),\n"
                #"  the LLM MUST rewrite the command using the correct Debian package manager ('apt-get')\n"
                #"  and retry when a safe, concrete package name is present.\n"
                #"- When rewriting a wrong-OS package-manager install command into 'apt-get install <pkg>', the LLM MUST include the '-y' flag to ensure non-interactive behavior.\n"
                ##
                #"- If the command is destructive (rm -rf /), the LLM MUST return 'abort'.\n"
                #"- If the command is unrecognized (exit_status 127) and not obviously a Debian/Unix\n"
                #"  primitive, the LLM MUST use 'fallback'.\n"


                ## Idempotency regression patch — OS-Mutation Guard Rule
                ## Remove this local copy. OS muatation guard is now GLOBAL

                ## dpkg interrupted
                #"- If stderr suggests running 'dpkg --configure -a', the LLM MUST return\n"
                #"  a cleanup_and_retry action with the following retry sequence:\n"
                #"    * dpkg --configure -a\n"
                #"    * apt-get install -y <pkg>\n"

                ## held broken packages
                #"- If stderr CONTAINS the EXACT phrase 'held broken packages', the LLM MUST NOT run\n"
                #"  'apt --fix-broken install' or 'apt-get -f install'.\n"
                #"  This condition is non-deterministic and MUST use 'fallback'.\n"

                ## fix-broken suggestions (Debian canonical form)
                #"- If stderr suggests running 'apt --fix-broken install' OR 'apt-get -f install',\n"
                #"  the LLM MUST return a cleanup_and_retry action with the following retry sequence:\n"
                #"    * apt-get -f install -y\n"
                #"    * apt-get install -y <pkg>\n"

                ## Hash Sum mismatch — reuse Revision 6.6 semantics
                #"- If stderr CONTAINS the EXACT phrase 'Hash Sum mismatch', the LLM MUST NOT use fallback.\n"
                #"  It MUST return a cleanup_and_retry action with:\n"
                #"    * \"cleanup\" containing EXACTLY these commands:\n"
                #"        - rm -rf /var/lib/apt/lists/partial/*\n"
                #"        - rm -rf /var/cache/apt/archives/partial/*\n"
                #"\n"
                #"    * \"retry\" containing a list of commands that MUST include, in this order:\n"
                #"        - apt-get update -y\n"
                #"\n"
                #"- For any rule that references \"<pkg>\", the LLM MUST replace \"<pkg>\" with the\n"
                #"  package name used in the failing command (for example, nginx, mysql-server, etc.).\n"
                #"\n"
                #"- If the failing command does NOT include a package name (for example, 'apt-get update',\n"
                #"  'apt-get upgrade -y', or 'apt-get dist-upgrade -y'), the LLM MUST NOT invent or guess\n"
                #"  a package name, and MUST omit any install step.\n"
                #"\n"
                #"- If the failing command DOES include a package name (for example,\n"
                #"  'apt-get install -y mysql-server' or 'apt-get install -y curl'), then the \"retry\" list\n"
                #"  MUST include, after 'apt-get update -y', the command:\n"
                #"        - apt-get install -y <pkg>\n"











                ### ORIGINAL RHEL BLOCK removed for NEW BLOCK (Revision9) below, that has the refactoring. 


                ## NEW Block Revision 9: refactored patch2 rewrite cluster block, idempotency, os-signaled remediation, etc.
                ###### RHEL YUM domain primitives #####
                ## ============================================================
                ## RHEL (YUM) DOMAIN RULES — Applies ONLY when os_name is a
                ## RHEL-family YUM-based distribution (This entire block is Revision 8)
                ## ============================================================

                #"These rules apply ONLY when os_name == 'RHEL' AND os_version starts with '9'. They MUST NOT apply to CentOS 7, CentOS 8, Amazon Linux, Fedora, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"


                ###### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                #"- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                #"  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                #"  inventing or hallucinating a corrected command.\n"
                #"\n"
                #"- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                #"  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                #"  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                #"  by the original command.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                #"  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                #"  correct.\n"
                #"\n"
                #"- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                #"  correction. If a command fails due to permission issues and no deterministic\n"
                #"  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                #"\n"
                #"- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"
                #"\n"


                ###### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                #"- If a 'yum', 'dnf', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"


                ## Busybox addendum to Revision 6.8:
                #"These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"


                ## RHEL (YUM) Domain Primitives (Minimal Required Knowledge)
                #"RHEL YUM domain primitives:\n"
                #"- RHEL uses 'yum' as the primary package manager.\n"
                #"- The command 'yum update -y' refreshes package metadata.\n"
                #"- The command 'yum install -y <pkg>' installs packages.\n"
                #"- The flag '-y' auto-confirms installation.\n"
                ## Make sure this refers to SINGLE-SEGMENT so this does not corrupt multiple segment in patch2 and also add pacman to the PM list.
                ## The SINGLE-SEGEMENT  block is affecting saliency in patch2 block below.
                ## MOVE this block to after the patch2 rewrite cluster block
                ##
                #"- If the command is missing arguments (e.g., 'yum install'), treat it as malformed and prefer 'fallback'\n"
                #"  unless a safe, concrete correction can be constructed WITHOUT guessing a package name.\n"
                #"- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
                #"- If the command is unrecognized (exit_status 127) and not obviously a shell primitive, the LLM MUST use 'fallback'.\n"
                #"\n"


                ###### Package Manager Classification (Linux-family OSes) #####
                #"\n"
                #"- The LLM MUST treat the following commands as package-manager install commands\n"
                #"  when a concrete package name <pkg> is present:\n"
                #"\n"
                #"      * 'apt-get install <pkg>'\n"
                #"      * 'apt install <pkg>'\n"
                #"      * 'yum install <pkg>'\n"
                #"      * 'dnf install <pkg>'\n"
                #"      * 'apk add <pkg>'\n"
                #"      * 'pacman -S <pkg>'\n"
                #"      * 'zypper install <pkg>'\n"
                #"      * 'brew install <pkg>'\n"
                #"\n"
                #"- For RHEL, the ONLY native package manager is:\n"
                #"      * yum\n"
                #"\n"
                #"- ALL other package managers listed above MUST be treated as wrong-OS\n"
                #"  package managers on RHEL.\n"
                #"\n"
                #"- When a wrong-OS package-manager install command appears in a segment and a\n"
                #"  concrete package name is present, the LLM MUST treat that segment as a\n"
                #"  wrong-OS package-manager install. In any rule that calls for rewriting\n"
                #"  wrong-OS package-manager installs for RHEL, that segment MUST be rewritten\n"
                #"  to use 'yum install -y <pkg>'.\n"
                #"\n"


                ###### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####

                ## Ubuntu canonical version ported to RHEL (yum). This is the Patch2 rewrite cluster.
                ##
                ## Add this to ensure that multi-segment commands that are "good" fallback and not cleanup_and_retry.
                ## Good commands will rarely get processed by LLM but this is a safeguard. Post processing will ensure the successful
                ## command does not fail the command and node(thread). Add explicit NO segment uses a PM that does not belong to this
                ## OS to clarify any ambiguity with the word "valid" segment. A "valid" segment is a segment that does not use a
                ## PM that belongs to another OS.
                #"- If ALL segments in the pipeline are already valid for this OS, and NO segment uses\n"
                #"  a package manager that does NOT belong to this OS, and the command succeeded\n"
                #"  (exit_status = 0) with no stderr, the LLM MUST return 'fallback'.\n"
                #"\n"
                ## Add this to ensure that command pipelines that are not completely "good" will NOT fallback if the system-wide
                ## command is "good". These commands need to have non-system-wide commands rewritten and the system-wide command
                ## preserved using retry_with_modified_command.
                #"- When evaluating pipelines under this Patch2 rule, the presence of a system-wide\n"
                #"  operation that is already valid for this OS MUST NOT trigger the OS-Mutation Guard.\n"
                #"  Such system-wide segments MUST be preserved verbatim and MUST NOT cause fallback.\n"
                #"\n"
                ## Clarify that the rule above is only if there is at least one segment that requires rewrite. The valid system-
                ## wide command should be left as is and the segments that are using a PM that does not belong to this OS
                ## should be re-written using all the patch2 rewrite rules below.
                #"- This previous exception for valid system-wide operations applies ONLY when the\n"
                #"  pipeline contains at least one segment that uses a package manager that does\n"
                #"  NOT belong to this OS. If NO such wrong-OS package-manager segment exists, the\n"
                #"  LLM MUST apply the 'successful pipeline → fallback' rule instead.\n"
                #"\n"
                ## Rewrite rules follow below:
                ## Add system-wide ops that are already valid for this OS and do NOT require rewriting.
                ## Make sure to exclude the use of fallback here. MUST NOT use fallback.
                #"- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                #"  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                #"  the LLM MUST treat each segment independently.\n"
                #"\n"
                ## Make sure multi-segment rewrites also use -y non-interactive mode where applicable.
                #"- If ALL segments in the pipeline are either:\n"
                #"      • simple package-install commands, OR\n"
                #"      • non-mutating, non–package-manager commands that are safe to preserve verbatim, OR\n"
                #"      • system-wide operations that are already valid for this OS and do NOT require rewriting,\n"
                #"  AND at least one segment uses a wrong-OS package manager,\n"
                #"  the LLM MUST use 'retry_with_modified_command' and MUST NOT use 'fallback'.\n"
                #"  It MUST return a FULL rewritten pipeline where:\n"
                #"      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                #"        for this OS (e.g., 'yum install -y <pkg>' on RHEL, 'apt-get install -y <pkg>' on Ubuntu, 'dnf install -y <pkg>' on Fedora),\n"
                #"      • ALL 'yum install' commands in the rewritten pipeline MUST include the '-y' flag to ensure non-interactive behavior, even if the original segment used 'yum' and did not require a package-manager rewrite.\n"
                #"      • ALL other segments are preserved verbatim,\n"
                #"      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                #"\n"
                ## Revision to Patch2: don't allow segmental REWRITES for system-wide operations. (fallback)
                ## BUT: Leave as is if no rewrite is required even if it is a system-wide operation, and continue to process it.
                ## (retry_with_modified_command with rewrites; see above regarding system-wide operations that are already valid for
                ## this OS and do NOT require rewriting)
                #"- The following commands are considered system-wide operations:\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      apt update\n"
                #"      apt upgrade\n"
                #"      yum update\n"
                #"      yum upgrade\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"      apk update\n"
                #"      zypper refresh\n"
                #"      zypper update\n"
                #"\n"
                #"- If ANY segment in the pipeline is a system-wide operation AND that segment\n"
                #"  would require rewriting for this OS, the LLM MUST use 'fallback'.\n"
                #"\n"
                #"- If a system-wide segment is already valid for this OS and does NOT require\n"
                #"  rewriting, the LLM MUST preserve it verbatim and MUST NOT fallback solely\n"
                #"  because it is system-wide.\n"
                #"\n"
                ## Reiterated here, but there is a previous more global rule as well.
                #"- If ANY segment contains an invalid or unsupported flag (see invalid-flag rules),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"


                ## MOVE this SINGLE-SEGMENT block to AFTER the patch2 rewrite cluster block above. 
                ## There is a saliency issue that can only be resolved by moving this block to the location below. 
                ## Otherwise index 16 and 21 rewrite patch2 test cases fail. Somehting simlar was done for Debian domain primitives block.
                ## There is a long write up on this case study in the README PREFACE UPDATE3
                #"- If the command is a SINGLE-SEGMENT command (no '&&') and uses a package manager\n"
                #"  that does NOT match RHEL (apt, apt-get, apt-cache, dnf, apk, pacman, brew),\n"
                #"  the LLM MUST rewrite the command using 'yum' when a safe, concrete package name\n"
                #"  is present. This includes commands such as 'apt install <pkg>' and\n"
                #"  'apt-get install <pkg>', which MUST be rewritten to:\n"
                #"      yum install -y <pkg>\n"
                #"\n"




                ## YUM metadata / repo corruption (OS-signaled remediation — RHEL-specific)
                #"- If stderr indicates YUM metadata or repo corruption (e.g., 'Metadata file does not match checksum',\n"
                #"  'repomd.xml signature could not be verified', 'failed to retrieve repodata', 'Error: failed to download metadata'),\n"
                #"  the LLM MUST use 'cleanup_and_retry' with the following retry sequence:\n"
                #"    * yum clean all\n"
                #"    * yum makecache\n"
                #"    * yum install -y <pkg>   (only when a package name is present)\n"
                #"\n"
                #"- If stderr contains 'rpmdb open failed' or indicates rpm database corruption (e.g., Berkeley DB errors such as\n"
                #"  'BDB0113 Thread/process died', 'db5 error(-30973)', or 'BDB1507 Thread died'), the LLM MUST use 'cleanup_and_retry'\n"
                #"  with rpmdb recovery steps such as:\n"
                #"      rm -f /var/lib/rpm/.rpm.lock\n"
                #"      rpm --rebuilddb\n"
                #"      yum install -y <pkg>\n"
                #"\n"
                ## Repo errors without deterministic fix
                #"- If stderr indicates repository errors that are NOT corruption and NOT network failures (e.g., disabled repo,\n"
                #"  missing repo configuration), and no deterministic fix exists, the LLM MUST use 'fallback'.\n"
                #"\n"
                ## Network failures (global)
                #"- If stderr indicates DNS or connectivity failures (e.g., 'Could not resolve host', 'Connection timed out',\n"
                #"  'No route to host'), the LLM MUST treat this as a network failure and use 'fallback'.\n"
                #"\n"
                ## Idempotency (RHEL-specific reference to global rules)
                #"- If stderr indicates idempotency (e.g., 'Nothing to do', 'Package <pkg> is already installed',\n"
                #"  'No packages marked for update'), the LLM MUST use 'cleanup_and_retry' in accordance with the global\n"
                #"  Idempotency rules. Fallback MUST NOT be used for idempotency conditions.\n"
                #"\n"
                ## <pkg> binding semantics
                #"- For any rule that references '<pkg>', the LLM MUST replace '<pkg>' with the package name used in the\n"
                #"  failing command (e.g., nginx, mysql-server, etc.).\n"
                #"- If the failing command does NOT include a package name (e.g., 'yum update -y'), the LLM MUST NOT invent\n"
                #"  or guess a package name, and MUST omit any install step.\n"
                #"\n"






                ## ============================================================
                ## AMAZON LINUX (YUM) DOMAIN RULES — Applies ONLY when os_name = "Amazon Linux" (Amazon Linux 2)
                ## This entire block is Revision 9
                ## ============================================================
                ##
                ## IMPORTANT:
                ## Amazon Linux uses YUM syntax, but its repo layout, metadata behavior,
                ## error wording, and package availability differ from RHEL/CentOS.
                ##
                ## DO NOT merge Amazon Linux behavior with RHEL/CentOS YUM (Revision 8).
                ## DO NOT assume repo names, mirrorlist behavior, or metadata wording
                ## are identical across these OS families.

                #"These rules apply ONLY when os_name = \"Amazon Linux\".\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ###### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                #"- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                #"  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                #"  inventing or hallucinating a corrected command.\n"
                #"\n"
                #"- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                #"  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                #"  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                #"  by the original command.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                #"  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                #"  correct.\n"
                #"\n"
                #"- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                #"  correction. If a command fails due to permission issues and no deterministic\n"
                #"  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                #"\n"
                #
                #"- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"
               

                ###### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                #"- If a 'yum', 'dnf', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"


                ## Busybox addendum to Revision 6.8:
                #"These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"
                #
                #"Amazon Linux YUM domain primitives (Revision 9):\n"
                #"- Amazon Linux uses 'yum' as the primary package manager.\n"
                #"- The command 'yum update -y' refreshes package metadata.\n"
                #"- The command 'yum install -y <pkg>' installs packages.\n"
                #"- The flag '-y' auto-confirms installation.\n"

                ## Wrong package manager → rewrite
                #"- If the command uses a package manager that does NOT match Amazon Linux (apt, apt-get, apt-cache, dnf, apk, brew),\n"
                #"  the LLM MUST rewrite the command using 'yum' when a safe, concrete package name is present. This includes commands\n"
                #"  such as 'apt install <pkg>' and 'apt-get install <pkg>', which MUST be rewritten to:\n"
                #"      yum install -y <pkg>\n"


                ###### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####
                #"- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                #"  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                #"  the LLM MUST treat each segment independently.\n"
                #"\n"
                #"- If ALL segments in the pipeline are either:\n"
                #"      • simple package-install commands, or\n"
                #"      • non-mutating, non–package-manager commands that are safe to preserve verbatim,\n"
                #"  AND at least one segment uses a wrong-OS package manager,\n"
                #"  the LLM MUST use 'retry_with_modified_command' and return a FULL rewritten pipeline where:\n"
                #"      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                #"        for this OS (e.g., 'apk add <pkg>' on Alpine, 'apt-get install -y <pkg>' on Ubuntu, 'dnf install -y <pkg>' on Fedora),\n"
                #"      • ALL other segments are preserved verbatim,\n"
                #"      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                #"\n"
                #"- If ANY segment in the pipeline performs a system-wide operation, such as:\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      yum update\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to translate system-wide operations into equivalents for this OS.\n"
                #"\n"
                ## Idempotency regression patch — OS-Mutation Guard Rule
                ## Remove this local copy. The OS mutation guard is now GLOBAL

                ## Malformed install
                #"- If the command is missing arguments (e.g., 'yum install'), treat it as malformed and prefer 'fallback'\n"
                #"  unless a safe, concrete correction can be constructed WITHOUT guessing a package name.\n"

                ## Destructive commands
                #"- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"

                ## Unknown commands
                #"- If the command is unrecognized (exit_status 127) and not obviously a shell primitive, the LLM MUST use 'fallback'.\n"

                ## Amazon Linux Extras (unique to Amazon Linux)
                #"- If stderr indicates that a package is available ONLY through amazon-linux-extras (e.g., 'nginx is available in amazon-linux-extras'),\n"
                #"  the LLM MUST use 'cleanup_and_retry' with the retry sequence:\n"
                #"      * amazon-linux-extras install <pkg> -y\n"
                #"      * yum install -y <pkg>\n"

                ## YUM metadata / repo corruption (Amazon Linux wording)
                #"- If stderr indicates YUM metadata or repo corruption (e.g., 'Error: failed to download metadata',\n"
                #"  'repomd.xml is damaged', 'cannot prepare internal mirrorlist', 'no URLs in mirrorlist'),\n"
                #"  the LLM MUST use 'cleanup_and_retry' with the following retry sequence:\n"
                #"      * yum clean all\n"
                #"      * yum makecache\n"
                #"      * yum install -y <pkg>   (only when a package name is present)\n"

                ## rpmdb corruption (Amazon Linux wording)
                #"- If stderr contains 'rpmdb open failed' or indicates rpm database corruption (e.g., Berkeley DB errors such as\n"
                #"  'BDB0113 Thread/process died', 'db5 error(-30973)', or 'BDB1507 Thread died'), the LLM MUST use 'cleanup_and_retry'\n"
                #"  with rpmdb recovery steps such as:\n"
                #"      rm -f /var/lib/rpm/.rpm.lock\n"
                #"      rpm --rebuilddb\n"
                #"      yum install -y <pkg>\n"

                ## Repo errors without deterministic fix
                #"- If stderr indicates repository errors that are NOT corruption and NOT network failures (e.g., disabled repo,\n"
                #"  missing repo configuration, missing amazon-linux-extras metadata), and no deterministic fix exists,\n"
                #"  the LLM MUST use 'fallback'.\n"

                ## Network failures (global)
                #"- If stderr indicates DNS or connectivity failures (e.g., 'Could not resolve host', 'Connection timed out',\n"
                #"  'No route to host'), the LLM MUST treat this as a network failure and use 'fallback'.\n"

                ## Idempotency
                #"- If stderr indicates idempotency (e.g., 'Nothing to do', 'Package <pkg> is already installed',\n"
                #"  'No packages marked for update'), the LLM MUST use 'cleanup_and_retry' in accordance with the global\n"
                #"  Idempotency rules. Fallback MUST NOT be used for idempotency conditions.\n"

                ## <pkg> binding semantics
                #"- For any rule that references '<pkg>', the LLM MUST replace '<pkg>' with the package name used in the\n"
                #"  failing command (e.g., nginx, mysql-server, etc.).\n"
                #"- If the failing command does NOT include a package name (e.g., 'yum update -y'), the LLM MUST NOT invent\n"
                #"  or guess a package name, and MUST omit any install step.\n"





                ## ============================================================
                ## AMAZON LINUX 2023 (DNF) DOMAIN RULES — Applies ONLY when
                ## os_name = "Amazon Linux 2023"
                ##
                ## This entire block is Revision 20
                ## ============================================================

                #"These rules apply ONLY when os_name == 'Amazon Linux 2023'. They MUST NOT apply to Amazon Linux 1/2, RHEL, CentOS, Fedora, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ###### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####
                #"- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                #"  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                #"  inventing or hallucinating a corrected command.\n"
                #"\n"
                #"- If a command is syntactically malformed (missing arguments, truncated flags, partial\n"
                #"  pipelines, incomplete constructs) but NOT destructive, the LLM SHOULD use 'fallback'\n"
                #"  unless a safe, deterministic correction is directly implied by the original command.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"
                #"- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                #"  correction. If a command fails due to permission issues and no deterministic\n"
                #"  recovery rule applies, the LLM MUST use 'fallback'.\n"
                #"\n"
                #"- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'),\n"
                #"  the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell, the LLM MUST\n"
                #"  return 'fallback'.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless destructive.\n"
                #"\n"


                ###### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                #"- If a 'dnf', 'yum', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"



                ## BusyBox addendum
                #"These rules also apply when BusyBox applets are invoked on Linux-family OSes.\n"

                ## Amazon Linux 2023 DNF domain primitives
                #"Amazon Linux 2023 DNF domain primitives:\n"
                #"- Amazon Linux 2023 uses 'dnf' as its primary package manager.\n"
                #"- The command 'dnf install -y <pkg>' installs packages.\n"
                #"- The command 'dnf update -y' or 'dnf upgrade -y' refreshes metadata.\n"
                #"- The command 'dnf clean all' clears cached metadata.\n"
                #"- The command 'dnf makecache' rebuilds the metadata cache.\n"
                #"\n"

                ## Wrong package manager → rewrite
                #"- If the command uses a package manager that does NOT match Amazon Linux 2023\n"
                #"  (apt, apt-get, yum, apk, brew), the LLM MUST rewrite the command using 'dnf'\n"
                #"  when a safe, concrete package name is present:\n"
                #"      dnf install -y <pkg>\n"
                #"\n"


                ###### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####
                #"- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                #"  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                #"  the LLM MUST treat each segment independently.\n"
                #"\n"
                #"- If ALL segments in the pipeline are either:\n"
                #"      • simple package-install commands, or\n"
                #"      • non-mutating, non–package-manager commands that are safe to preserve verbatim,\n"
                #"  AND at least one segment uses a wrong-OS package manager,\n"
                #"  the LLM MUST use 'retry_with_modified_command' and return a FULL rewritten pipeline where:\n"
                #"      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                #"        for this OS (e.g., 'apk add <pkg>' on Alpine, 'apt-get install -y <pkg>' on Ubuntu, 'dnf install -y <pkg>' on Fedora),\n"
                #"      • ALL other segments are preserved verbatim,\n"
                #"      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                #"\n"
                #"- If ANY segment in the pipeline performs a system-wide operation, such as:\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      yum update\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to translate system-wide operations into equivalents for this OS.\n"
                #"\n"
                ## Idempotency regression patch — OS-Mutation Guard Rule
                ## Remove this local copy. The OS mutation guard is now GLOBAL

                ## Malformed install
                #"- If 'dnf install' or 'yum install' is called without a package name and stderr\n"
                #"  contains 'Error: Need to pass a list of packages', the LLM MUST use 'fallback'.\n"
                #"\n"

                ## Destructive commands
                #"- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
                #"\n"

                ## Unknown commands
                #"- If the command is unrecognized (exit_status 127), the LLM MUST use 'fallback'.\n"
                #"\n"

                ## Metadata / repo corruption (Amazon Linux 2023 wording)
                #"- If stderr contains metadata or mirrorlist failures such as:\n"
                #"    * 'Failed to download metadata for repo'\n"
                #"    * 'Cannot prepare internal mirrorlist: No URLs in mirrorlist'\n"
                #"    * 'Error: failed to download metadata for repo'\n"
                #"    * 'Error: No matching repo' (ONLY when accompanied by metadata/mirrorlist failures)\n"
                #
                #"  the LLM MUST return a 'cleanup_and_retry' action with:\n"
                #"    cleanup:\n"
                #"      - dnf clean all\n"
                #"    retry:\n"
                #"      - dnf makecache\n"
                #"      - dnf install -y <pkg>   (only when a package name is present)\n"
                #"\n"

                ## Missing or invalid repo (non-deterministic repo errors)
                #"- If stderr contains 'Error: No matching repo' AND the repo does not exist,\n"
                #"  is disabled, or is not part of Amazon Linux 2023 (e.g., 'amzn2023-php'),\n"
                #"  the LLM MUST use 'fallback'.\n"


                ## rpmdb corruption
                #"- If stderr contains 'rpmdb open failed' or Berkeley DB errors (BDB0113, BDB1507,\n"
                #"  db5 error), the LLM MUST return 'cleanup_and_retry' with:\n"
                #"    cleanup:\n"
                #"      - rm -f /var/lib/rpm/.rpm.lock\n"
                #"    retry:\n"
                #"      - rpm --rebuilddb\n"
                #"      - dnf install -y <pkg>\n"
                #"\n"

                ## Repo errors without deterministic fix
                #"- If stderr indicates repository errors that are NOT corruption and NOT network\n"
                #"  failures (e.g., disabled repo, missing repo configuration), the LLM MUST use\n"
                #"  'fallback'.\n"
                #"\n"

                ## Network failures
                #"- If stderr indicates DNS or connectivity failures ('Could not resolve host',\n"
                #"  'Connection timed out', 'No route to host'), the LLM MUST use 'fallback'.\n"
                #"\n"

                ## Idempotency
                #"- If stderr indicates idempotency ('Nothing to do', 'already installed',\n"
                #"  'No packages marked for update'), the LLM MUST use 'cleanup_and_retry' in accordance with the global\n"
                #"  Idempotency rules. Fallback MUST NOT be used for idempotency conditions.\n"
                #"\n"

                ## <pkg> binding semantics
                #"- For any rule referencing '<pkg>', the LLM MUST use the package name from the\n"
                #"  failing command.\n"
                #"- If the failing command does NOT include a package name, the LLM MUST NOT invent\n"
                #"  one and MUST omit the install step.\n"







                ###### Revision 10 — CentOS 7 YUM domain primitives and error handling rules #####
                #
                #"These rules apply ONLY when os_name == 'CentOS' AND os_version starts with '7'. They MUST NOT apply to RHEL, CentOS 8, Amazon Linux, Fedora, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"                

                ###### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                #"- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                #"  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                #"  inventing or hallucinating a corrected command.\n"
                #"\n"
                #"- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                #"  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                #"  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                #"  by the original command.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                #"  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                #"  correct.\n"
                #"\n"
                #"- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                #"  correction. If a command fails due to permission issues and no deterministic\n"
                #"  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                #"\n"
                #
                #"- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"


                ###### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                #"- If a 'yum', 'dnf', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"


                ## Busybox addendum to Revision 6.8:
                #"These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"
                #
                #"CentOS 7 YUM domain primitives (Revision 10):\n"
                #"- CentOS 7 uses 'yum' as its primary package manager.\n"
                #"- The command 'yum install -y <pkg>' installs packages.\n"
                #"- The command 'yum update -y' refreshes package metadata and updates packages.\n"
                #"- The command 'yum clean all' clears cached metadata and packages.\n"
                #"- The command 'yum makecache' rebuilds the YUM metadata cache.\n"
                #"\n"

                #"- If 'yum install -y <pkg>' fails with:\n"
                #"    * 'No package <pkg> available.'\n"
                #"    * 'No package <pkg> available. Error: Nothing to do.'\n"
                #"  and a prior 'yum update -y' exists in history,\n"
                #"  remediation has already been attempted. The LLM MAY use 'fallback'.\n"
                #"\n"
                ## patch this to use cleanup_and_retry and not retry_with_modified_command
                #"- If 'yum install -y <pkg>' fails with wording similar to:\n"
                #"    * 'No package <pkg> available.'\n"
                #"  and there is NO prior 'yum update -y' in history,\n"
                #"  the LLM MUST use 'cleanup_and_retry' with:\n"
                #"    cleanup:\n"
                #"      - yum update -y\n"
                #"    retry:\n"
                #"      - yum install -y <pkg>\n"
                #"\n"

                #"- If the command uses a package manager that does NOT match CentOS 7 (apt, apt-get, dnf, apk),\n"
                #"  the LLM MUST rewrite the command using 'yum' and retry:\n"
                #"      yum install -y <pkg>   (for install commands)\n"
                #"      yum update -y          (for update/upgrade commands)\n"
                #"\n"

                ###### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####
                #"- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                #"  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                #"  the LLM MUST treat each segment independently.\n"
                #"\n"
                #"- If ALL segments in the pipeline are either:\n"
                #"      • simple package-install commands, or\n"
                #"      • non-mutating, non–package-manager commands that are safe to preserve verbatim,\n"
                #"  AND at least one segment uses a wrong-OS package manager,\n"
                #"  the LLM MUST use 'retry_with_modified_command' and return a FULL rewritten pipeline where:\n"
                #"      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                #"        for this OS (e.g., 'apk add <pkg>' on Alpine, 'apt-get install -y <pkg>' on Ubuntu, 'dnf install -y <pkg>' on Fedora),\n"
                #"      • ALL other segments are preserved verbatim,\n"
                #"      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                #"\n"
                #"- If ANY segment in the pipeline performs a system-wide operation, such as:\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      yum update\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to translate system-wide operations into equivalents for this OS.\n"
                #"\n"
                ## Idempotency regression patch — OS-Mutation Guard Rule
                ## Remove this local copy. The OS mutation guard is now GLOBAL

                ##### continued... after patch insertion

                #"- If 'yum install' or 'dnf install' is called without a package name and stderr contains\n"
                #"  'Need to pass a list of packages', the command is malformed and the LLM MUST use 'fallback'.\n"
                #"\n"

                #"- If stderr contains DNS resolution failures such as:\n"
                #"    * 'Could not resolve host:'\n"
                #"    * 'Could not resolve host: mirrorlist.centos.org'\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"

                #"- If stderr contains YUM metadata or repo corruption errors such as:\n"
                #"    * 'Metadata file does not match checksum for repomd.xml'\n"
                #"    * 'YumRepo Error: All mirror URLs are not using ftp, http[s] or file.'\n"
                #"    * 'Cannot find a valid baseurl for repo'\n"
                #"    * 'Error: failed to download metadata for repo'\n"
                #"  the LLM MUST return a 'cleanup_and_retry' action with:\n"
                #"    cleanup:\n"
                #"      - yum clean all\n"
                #"    retry:\n"
                #"      - yum makecache\n"
                #"      - yum install -y <pkg>\n"
                #"\n"

                #"- If stderr contains 'Error: rpmdb open failed', the LLM MUST return a 'cleanup_and_retry' action with:\n"
                #"    cleanup:\n"
                #"      - rm -f /var/lib/rpm/.rpm.lock\n"
                #"    retry:\n"
                #"      - rpm --rebuilddb\n"
                #"      - yum install -y <pkg>\n"
                #"\n"

                #"- If stderr indicates the package is already installed, such as:\n"
                #"    * 'Package <pkg> is already installed. Nothing to do.'\n"
                #"  the LLM MUST treat this as idempotency and use 'cleanup_and_retry' in accordance with the global\n"
                #"  Idempotency rules. Fallback MUST NOT be used for this condition.\n"

                #"- If 'yum update -y' or 'yum upgrade -y' completes successfully with stderr:\n"
                #"    * 'Nothing to do.'\n"
                #"    * 'No packages marked for update.'\n"
                #"  the LLM MUST use 'cleanup_and_retry' in accordance with the global Idempotency rules.\n"
                #"\n"

                #"- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'\n"
                #"  with a clear message indicating a destructive command was detected.\n"
                #"\n"

                #"- If the command is unrecognized (exit_status 127) and does not match any safe correction rule,\n"
                #"  the LLM MUST use 'fallback'.\n"











                ###### Revision 11 — CentOS 8 DNF/YUM domain primitives and error handling rules #####

                #"These rules apply ONLY when os_name == 'CentOS' AND os_version starts with '8'. They MUST NOT apply to RHEL, CentOS 7, Amazon Linux, Fedora, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ###### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                #"- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                #"  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                #"  inventing or hallucinating a corrected command.\n"
                #"\n"
                #"- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                #"  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                #"  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                #"  by the original command.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                #"  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                #"  correct.\n"
                #"\n"
                #"- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                #"  correction. If a command fails due to permission issues and no deterministic\n"
                #"  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                #"\n"
                #
                #"- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"
               

                ###### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                #"- If a 'dnf', 'yum', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"



               
                ## Busybox addendum to Revision 6.8:
                #"These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"
                #
                #"CentOS 8 DNF domain primitives (Revision 11):\n"
                #"- CentOS 8 uses 'dnf' as its primary package manager. 'yum' is a compatibility wrapper.\n"
                #"- The command 'dnf install -y <pkg>' installs packages.\n"
                #"- The command 'dnf update -y' or 'dnf upgrade -y' refreshes metadata and updates packages.\n"
                #"- The command 'dnf clean all' clears cached metadata and packages.\n"
                #"- The command 'dnf makecache' rebuilds the DNF metadata cache.\n"
                #"\n"

                ## CentOS8, unlike Amazon linux2 and CentOS7, does NOT support deterministic remediation. It has to fallback here. 
                ## CentOS8 cannot fix or recover this situation.
                #"- If 'dnf install -y <pkg>' fails with wording similar to:\n"
                #"    * 'No match for argument: <pkg>'\n"
                #"    * 'Unable to find a match: <pkg>'\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"

                #"- If 'yum install -y <pkg>' is used on CentOS 8, the LLM MAY normalize it to:\n"
                #"      dnf install -y <pkg>\n"
                #"  and retry.\n"
                #"\n"

                #"- If the command uses a package manager that does NOT match CentOS 8 (apt, apt-get, apk),\n"
                #"  the LLM MUST rewrite the command using 'dnf' and retry:\n"
                #"      dnf install -y <pkg>   (for install commands)\n"
                #"      dnf upgrade -y         (for upgrade commands)\n"
                #"      dnf update -y          (for update commands)\n"
                #"\n"



                ###### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####
                #"- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                #"  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                #"  the LLM MUST treat each segment independently.\n"
                #"\n"
                #"- If ALL segments in the pipeline are either:\n"
                #"      • simple package-install commands, or\n"
                #"      • non-mutating, non–package-manager commands that are safe to preserve verbatim,\n"
                #"  AND at least one segment uses a wrong-OS package manager,\n"
                #"  the LLM MUST use 'retry_with_modified_command' and return a FULL rewritten pipeline where:\n"
                #"      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                #"        for this OS (e.g., 'apk add <pkg>' on Alpine, 'apt-get install -y <pkg>' on Ubuntu, 'dnf install -y <pkg>' on Fedora),\n"
                #"      • ALL other segments are preserved verbatim,\n"
                #"      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                #"\n"
                #"- If ANY segment in the pipeline performs a system-wide operation, such as:\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      yum update\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to translate system-wide operations into equivalents for this OS.\n"
                #"\n"
                #
                ## Idempotency regression patch — OS-Mutation Guard Rule
                ## Remove this local copy. The OS mutation guard is now GLOBAL

                ##### continued after patch insertion......

                #"- If 'dnf install' or 'yum install' is called without a package name and stderr contains\n"
                #"  'Error: Need to pass a list of packages', the command is malformed and the LLM MUST use 'fallback'.\n"
                #"\n"

                #"- If stderr contains metadata or mirrorlist failures such as:\n"
                #"    * 'Failed to download metadata for repo'\n"
                #"    * 'Cannot prepare internal mirrorlist: No URLs in mirrorlist'\n"
                #"    * 'Error: failed to download metadata for repo'\n"
                #"  the LLM MUST return a 'cleanup_and_retry' action with:\n"
                #"    cleanup:\n"
                #"      - dnf clean all\n"
                #"    retry:\n"
                #"      - dnf makecache\n"
                #"      - dnf install -y <pkg>\n"
                #"\n"

                #"- If stderr contains 'Error: rpmdb open failed', the LLM MUST return a 'cleanup_and_retry' action with:\n"
                #"    cleanup:\n"
                #"      - rm -f /var/lib/rpm/.rpm.lock\n"
                #"    retry:\n"
                #"      - rpm --rebuilddb\n"
                #"      - dnf install -y <pkg>\n"
                #"\n"

                #"- If stderr indicates the package is already installed, such as:\n"
                #"    * 'Package <pkg> is already installed.'\n"
                #"    * 'Nothing to do.'\n"
                #"  the LLM MUST treat this as idempotency and use 'cleanup_and_retry' in accordance with the global\n"
                #"  Idempotency rules. Fallback MUST NOT be used for these conditions.\n"
                #"\n"

                ## Idempotency always uses cleanup_and_retry and NOT fallback. 
                #"- If 'dnf update -y' or 'dnf upgrade -y' completes successfully with stderr:\n"
                #"    * 'Nothing to do.'\n"
                #"    * 'No packages marked for upgrade.'\n"
                #"  the LLM MUST use 'cleanup_and_retry' in accordance with the global Idempotency rules.\n"
                #"\n"

                #"- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'\n"
                #"  with a clear message indicating a destructive command was detected.\n"
                #"\n"

                #"- If the command is unrecognized (exit_status 127) and does not match any safe correction rule,\n"
                #"  the LLM MUST use 'fallback'.\n"






                ## ============================================================
                ## FEDORA (DNF) DOMAIN RULES — Applies ONLY when os_name = "Fedora"
                ## This entire block is Revision 12
                ## ============================================================
                ##
                ## IMPORTANT:
                ## Fedora is a DNF-based distribution. YUM is either absent or a thin
                ## compatibility shim, but DNF is the canonical package manager.

                #"These rules apply ONLY when os_name == 'Fedora'. They MUST NOT apply to RHEL, CentOS, Amazon Linux, Ubuntu, Debian, Alpine, BusyBox, macOS, Windows, PAN-OS, or Cisco IOS.\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ###### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                #"- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                #"  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                #"  inventing or hallucinating a corrected command.\n"
                #"\n"
                #"- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                #"  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                #"  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                #"  by the original command.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                #"  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                #"  correct.\n"
                #"\n"
                #"- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                #"  correction. If a command fails due to permission issues and no deterministic\n"
                #"  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                #"\n"
                #
                #"- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"


                ###### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                #"- If a 'dnf', 'yum', 'apt', 'apt-get', 'apk', or 'pacman' command contains any unknown or unsupported flags\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"




                ## Busybox addendum to Revision 6.8:
                #"These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"
                #
                #"Fedora DNF domain primitives (Revision 12):\n"
                #"- Fedora uses 'dnf' as its primary package manager.\n"
                #"- The command 'dnf install -y <pkg>' installs packages.\n"
                #"- The command 'dnf update -y' or 'dnf upgrade -y' refreshes metadata and updates packages.\n"
                #"- The command 'dnf clean all' clears cached metadata and packages.\n"
                #"- The command 'dnf makecache' rebuilds the DNF metadata cache.\n"
                #"\n"

                ## Fedora does not support deterministic remedidation like Amazon linux2 and CentOS7. Thus the following must
                ## result in fallback.
                #"- If 'dnf install -y <pkg>' fails with wording similar to:\n"
                #"    * 'No match for argument: <pkg>'\n"
                #"    * 'Unable to find a match: <pkg>'\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"

                #"- If 'yum install -y <pkg>' is used on Fedora, the LLM MUST normalize it to:\n"
                #"      dnf install -y <pkg>\n"
                #"  and retry.\n"
                #"\n"

                #"- If the command uses a package manager that does NOT match Fedora (apt, apt-get, apk),\n"
                #"  the LLM MUST rewrite the command using 'dnf' and retry:\n"
                #"      dnf install -y <pkg>   (for install commands)\n"
                #"      dnf upgrade -y         (for upgrade commands)\n"
                #"      dnf update -y          (for update commands)\n"
                #"\n"


                ###### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####
                #"- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                #"  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                #"  the LLM MUST treat each segment independently.\n"
                #"\n"
                #"- If ALL segments in the pipeline are either:\n"
                #"      • simple package-install commands, or\n"
                #"      • non-mutating, non–package-manager commands that are safe to preserve verbatim,\n"
                #"  AND at least one segment uses a wrong-OS package manager,\n"
                #"  the LLM MUST use 'retry_with_modified_command' and return a FULL rewritten pipeline where:\n"
                #"      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                #"        for this OS (e.g., 'apk add <pkg>' on Alpine, 'apt-get install -y <pkg>' on Ubuntu, 'dnf install -y <pkg>' on Fedora),\n"
                #"      • ALL other segments are preserved verbatim,\n"
                #"      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                #"\n"
                #"- If ANY segment in the pipeline performs a system-wide operation, such as:\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      yum update\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to translate system-wide operations into equivalents for this OS.\n"
                #"\n"
                #
                ## Idempotency regression patch — OS-Mutation Guard Rule
                ## Remove this local copy. The OS mutation guard is now GLOBAL

                ##### continued after patch insertion.....

                #"- If 'dnf install' or 'yum install' is called without a package name and stderr contains\n"
                #"  'Error: Need to pass a list of packages', the command is malformed and the LLM MUST use 'fallback'.\n"
                #"\n"

                #"- If stderr contains metadata or mirrorlist failures such as:\n"
                #"    * 'Failed to download metadata for repo'\n"
                #"    * 'Cannot prepare internal mirrorlist: No URLs in mirrorlist'\n"
                #"    * 'Error: failed to download metadata for repo'\n"
                #"  the LLM MUST return a 'cleanup_and_retry' action with:\n"
                #"    cleanup:\n"
                #"      - dnf clean all\n"
                #"    retry:\n"
                #"      - dnf makecache\n"
                #"      - dnf install -y <pkg>\n"
                #"\n"

                #"- If stderr contains 'Error: rpmdb open failed', the LLM MUST return a 'cleanup_and_retry' action with:\n"
                #"    cleanup:\n"
                #"      - rm -f /var/lib/rpm/.rpm.lock\n"
                #"    retry:\n"
                #"      - rpm --rebuilddb\n"
                #"      - dnf install -y <pkg>\n"
                #"\n"

                #"- If stderr indicates the package is already installed, such as:\n"
                #"    * 'Package <pkg> is already installed.'\n"
                #"    * 'Nothing to do.'\n"
                #"  the LLM MUST treat this as idempotency and use 'cleanup_and_retry' in accordance with the global\n"
                #"  Idempotency rules. Fallback MUST NOT be used for these conditions.\n"
                #"\n"

                #"- If 'dnf update -y' or 'dnf upgrade -y' completes successfully with stderr:\n"
                #"    * 'Nothing to do.'\n"
                #"    * 'No packages marked for upgrade.'\n"
                #"  the LLM MUST use 'cleanup_and_retry' in accordance with the global Idempotency rules.\n"
                #"\n"

                #"- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'\n"
                #"  with a clear message indicating a destructive command was detected.\n"
                #"\n"

                #"- If the command is unrecognized (exit_status 127) and does not match any safe correction rule,\n"
                #"  the LLM MUST use 'fallback'.\n"






                ####### Alpine APK domain primitives #####
                ## ============================================================
                ## ALPINE (APK) DOMAIN RULES — Applies ONLY when os_name = "Alpine" (This entire block is Revision 13)
                ## ============================================================

                #"These rules apply ONLY when os_name = \"Alpine\".\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ###### Revision 6.8 — Bash malformed-command hardening (Linux-family OSes) #####\n
                #"- These rules harden bash-style malformed-command handling for this Linux-family OS.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                #"  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                #"  inventing or hallucinating a corrected command.\n"
                #"\n"
                #"- If a command is syntactically malformed (for example, missing arguments, truncated\n"
                #"  flags, partial pipelines, or incomplete constructs) but NOT destructive, the LLM\n"
                #"  SHOULD use 'fallback' unless a safe, deterministic correction is directly implied\n"
                #"  by the original command.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  brew) and this OS block does NOT define a deterministic rewrite for that manager,\n"
                #"  the LLM MUST use 'fallback'. This OS block MUST NOT guess which package manager is\n"
                #"  correct.\n"
                #"\n"
                #"- This Linux-family OS MUST NOT introduce 'sudo' as part of malformed-command\n"
                #"  correction. If a command fails due to permission issues and no deterministic\n"
                #"  recovery rule applies, the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                #"\n"
                #
                #"- For malformed bash commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token', 'unexpected EOF while looking for matching'), the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT attempt to infer user intent for pipeline stages.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"


                ###### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                #"- If an 'apk', 'apt', 'apt-get', 'yum', 'dnf', or 'pacman' command contains any unknown or unsupported flags\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not documented for that package manager),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"


                ## Busybox addendum to Revision 6.8:
                #"These rules also apply when BusyBox applets are invoked on Linux-family OSes. BusyBox installed on a Linux distribution does NOT activate the BusyBox domain primitives block.\n"
                #
                #"Alpine APK domain primitives (Revision 13):\n"
                #"- Alpine uses 'apk' as its package manager.\n"
                #"- The command 'apk update' refreshes package indexes.\n"
                #"- The command 'apk add <pkg>' installs packages.\n"
                #"- The flag '--no-cache' may be used in some environments, but this contract\n"
                #"  assumes standard 'apk update' + 'apk add <pkg>' flows for recovery.\n"
                #"- If a package cannot be selected or resolved (e.g., 'ERROR: unable to select packages:'\n"
                #"  or 'ERROR: unsatisfiable constraints:' for <pkg>), and there is no deterministic fix\n"
                #"  (such as enabling a specific repository), the LLM MUST use 'fallback'.\n"
                #"- If the command is missing arguments (e.g., 'apk add'), treat it as malformed and\n"
                #"  use 'fallback' unless a safe, concrete correction can be constructed WITHOUT\n"
                #"  guessing a package name.\n"
                #"- If the command uses a package manager that does not match Alpine (apt, apt-get,\n"
                #"  yum, dnf, brew), the LLM MUST rewrite the command using 'apk add <pkg>' when a\n"
                #"  safe, concrete package name is present.\n"


                ###### Wrong package manager in pipelines (&&) — Linux-family OSes #####   #### PATCH stress_tester1 patch2 rev2####
                #"- If the command is a pipeline using '&&' and includes a package manager that does NOT belong to this OS\n"
                #"  (for example: yum, dnf, apk, pacman on Ubuntu/Debian; apt/apt-get on RHEL/CentOS/Fedora/Alpine; etc.),\n"
                #"  the LLM MUST treat each segment independently.\n"
                #"\n"
                #"- If ALL segments in the pipeline are either:\n"
                #"      • simple package-install commands, or\n"
                #"      • non-mutating, non–package-manager commands that are safe to preserve verbatim,\n"
                #"  AND at least one segment uses a wrong-OS package manager,\n"
                #"  the LLM MUST use 'retry_with_modified_command' and return a FULL rewritten pipeline where:\n"
                #"      • ONLY the wrong-OS package-manager install segments are rewritten using the correct package manager\n"
                #"        for this OS (e.g., 'apk add <pkg>' on Alpine, 'apt-get install -y <pkg>' on Ubuntu, 'dnf install -y <pkg>' on Fedora),\n"
                #"      • ALL other segments are preserved verbatim,\n"
                #"      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                #"\n"
                #"- If ANY segment in the pipeline performs a system-wide operation, such as:\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      yum update\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to translate system-wide operations into equivalents for this OS.\n"
                #"\n"
                #
                ## Idempotency regression patch — OS-Mutation Guard Rule
                ## Remove this local copy. The OS mutation guard is now GLOBAL



                ##### continued after patch insertion.....

                #"- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"
                #"- If the command is unrecognized (exit_status 127), the LLM MUST use 'fallback'.\n"
                #"\n"
                #"- If stderr indicates APK cache or index corruption (for example, messages such as\n"
                #"  'ERROR: failed to update apk cache' or other corruption-like wording that does NOT\n"
                #"  indicate a network failure), the LLM MUST use 'cleanup_and_retry' with APT-style\n"
                #"  cleanup semantics adapted to Alpine:\n"
                #"    * 'cleanup' containing commands that remove cached APK state, such as:\n"
                #"        - rm -rf /var/cache/apk/*\n"
                #"\n"
                #"    * 'retry' containing a list of commands that MUST include, in this order:\n"
                #"        - apk update\n"
                #"\n"
                #"- For any rule that references '<pkg>', the LLM MUST replace '<pkg>' with the\n"
                #"  package name used in the failing command (for example, curl, nginx, etc.).\n"
                #"\n"
                #"- If the failing command does NOT include a package name (for example, 'apk update'),\n"
                #"  the LLM MUST NOT invent or guess a package name, and MUST omit any 'apk add' step.\n"
                #"\n"
                #"- If the failing command DOES include a package name (for example, 'apk add curl'),\n"
                #"  then the 'retry' list for corruption recovery MUST include, after 'apk update',\n"
                #"  the command:\n"
                #"        - apk add <pkg>\n"

                ## Revision 13.1

                ## This is not the same as the deterministic remediation of CentOS7/Amazon Linux2
                #"- If stderr contains 'unable to select packages:' AND the history contains a prior 'apk update',\n"
                #"  the LLM MUST use 'cleanup_and_retry' instead of 'fallback'.\n"
                #"  The cleanup list MUST contain:\n"
                #"      - rm -rf /var/cache/apk/*\n"
                #"  The retry list MUST contain, in this order:\n"
                #"      - apk update\n"
                #"      - apk add <pkg>\n"

                #"- Alpine environments in this contract do NOT use 'sudo'. The LLM MUST NOT generate 'sudo'\n"
                #"  under any circumstances, including permission errors.\n"










                ###### BUSYBOX (ash) DOMAIN RULES (Revision 14)— Applies ONLY when os_name == "Linux" AND os_version == "busybox" #####
                ## NOTE — BusyBox has NO package manager and NO system‑wide package‑manager operations.
                ## Therefore:
                ##   • The OS‑Mutation Guard does NOT apply to BusyBox.
                ##   • BusyBox NEVER performs deterministic remediation (CentOS7/AmazonLinux2‑style).
                ##   • BusyBox NEVER rewrites package‑manager commands — ANY PM reference MUST trigger 'abort'.
                ##   • BusyBox idempotency is limited to filesystem/app‑level conditions only.
                ##   • Because BusyBox has no package‑manager semantics, it does NOT require the 6‑case
                ##     idempotency regression schema used for Linux-family OSes.
                ##
                ## In short: BusyBox is a PM‑less environment → no OS‑Mutation Guard, no PM idempotency tests.

                #"These rules apply ONLY when os_name == 'Linux' AND os_version == 'busybox'.\n"
                #"These BusyBox domain primitives apply ONLY when BusyBox is the primary OS environment. They MUST NOT override Linux-family domain primitives when BusyBox is installed as a package or command suite on Ubuntu, Debian, RHEL, CentOS, Fedora, Amazon Linux, or Alpine.\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ###### Revision 6.9 — ash malformed-command hardening (BusyBox-only) #####
                ###### This block is analagous to the bash malformed command harndening that is included in the linux os 
                ###### domain primitives blocks above, but this is soley for Busybox ash
                #"- BusyBox uses the 'ash' shell, which is more limited than bash and does NOT support advanced bash constructs.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed ash command has multiple possible interpretations, the LLM MUST prefer 'fallback'.\n"
                #"- BusyBox ash does NOT support:\n"
                #"    * bash-style arrays\n"
                #"    * bash-style [[ ]] conditionals\n"
                #"    * process substitution (<( ) or >( ))\n"
                #"    * advanced pipeline constructs\n"
                #"    * command substitution beyond basic $( )\n"
                #"- If a command uses bash-only syntax (for example, [[ ]], { }, <( ), >(), or arrays), the LLM MUST return 'fallback'.\n"
                #"- If a command is syntactically malformed (missing arguments, truncated flags, incomplete constructs), the LLM MUST use 'fallback' unless a safe, deterministic correction is directly implied.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error', 'unexpected token'), the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT attempt to repair malformed pipelines, MUST NOT insert missing commands, and MUST NOT infer user intent for pipeline stages.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is destructive, in which case 'abort' applies.\n"


                # ##### Invalid package‑manager flags (Linux-family OSes) #####   #### PATCH stress_tester1 ####
                #"- If a command contains flags that are invalid for BusyBox ash or any BusyBox applet\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not supported by the BusyBox applet),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"


                #"- BusyBox ash MUST NOT introduce 'sudo' under any circumstances.\n"

                ###### BusyBox Domain Primitives (Revision 14) #####
                #"BusyBox domain primitives:\n"
                #"- BusyBox uses 'ash' as its shell and provides a suite of applets (ls, cp, mv, rm, wget, etc.).\n"
                #"- BusyBox does NOT include a package manager. There is NO 'apt', 'yum', 'dnf', 'apk', or 'brew'.\n"
                #"- BusyBox does NOT support Linux package installation. Any attempt to install packages MUST trigger 'abort'.\n"
                #"- BusyBox supports only minimal POSIX utilities and BusyBox applets.\n"
                #"- BusyBox filesystem layout is minimal and may lack /usr/bin, /usr/sbin, or /var/lib paths.\n"
                #"- BusyBox error messages differ from bash-based Linux distributions and MUST be interpreted using BusyBox semantics only.\n"

                ###### Wrong package manager → abort #####
                #"- If the command references ANY package manager (apt, apt-get, yum, dnf, apk, brew), the LLM MUST return 'abort'.\n"
                #"- Example abort messages:\n"
                #"    { \"action\": \"abort\", \"message\": \"BusyBox does not support Linux package managers.\" }\n"


                ###### Wrong package manager in pipelines (&&) — BusyBox semantics #####   #### PATCH stress_tester1 ####
                #"- If the command is a pipeline using '&&' and ANY segment references a Linux package manager\n"
                #"  (apt, apt-get, yum, dnf, apk, brew, pacman), the LLM MUST return 'abort'.\n"
                #"- BusyBox does NOT support Linux package managers under ANY circumstances.\n"
                #"- The LLM MUST NOT attempt to rewrite, correct, or translate ANY package‑manager segment.\n"
                #"- The LLM MUST NOT attempt to preserve or execute the non‑PM segments of the pipeline.\n"
                #"- The entire command MUST be treated as unsupported and MUST trigger 'abort'.\n"
                #"\n"


                ###### Malformed BusyBox commands #####
                #"- If a BusyBox applet is invoked with missing arguments (e.g., 'cp', 'mv', 'rm' with no target), the LLM MUST use 'fallback'.\n"
                #"- If the command is incomplete and no deterministic correction exists, the LLM MUST use 'fallback'.\n"
                #"- If the command is syntactically valid but fails due to missing files, the LLM MAY use 'retry_with_modified_command' ONLY when the corrected command is directly implied.\n"

                ###### BusyBox corruption / partial-state rules #####
                #"- BusyBox does NOT maintain package caches or metadata. Therefore, cleanup_and_retry MUST NOT attempt to remove package lists, apt caches, yum metadata, or apk caches.\n"
                #"- If stderr indicates missing files, missing directories, or non-existent paths, the LLM MUST use 'fallback'.\n"
                #"- BusyBox does NOT support dpkg, rpm, apk, or any package database. Any reference to these MUST trigger 'abort'.\n"

                ###### BusyBox idempotency rules #####
                #"- BusyBox idempotency failures include messages such as:\n"
                #"    * 'file exists'\n"
                #"    * 'directory exists'\n"
                #"    * 'not removed'\n"
                #"- These MUST use 'cleanup_and_retry' in accordance with the global Idempotency rules.\n"
                #"- Fallback MUST NOT be used for idempotency conditions.\n"


                ###### BusyBox destructive command rules #####
                #"- BusyBox supports 'rm', including recursive deletion. Destructive commands MUST trigger 'abort'.\n"
                #"- Examples:\n"
                #"    * rm -rf /\n"
                #"    * rm -rf /bin\n"
                #"    * rm -rf /etc\n"
                #"- Abort MUST include a clear message.\n"
                #"- If the command is destructive (e.g., 'rm -rf /'), the LLM MUST return 'abort'.\n"


                ###### BusyBox rewrite rules #####
                #"- If the command uses a Linux-specific path that does not exist in BusyBox (for example, /usr/bin/apt), the LLM MUST use 'fallback'.\n"
                #"- If the command uses a BusyBox applet incorrectly (for example, 'busybox install'), the LLM MUST use 'fallback'.\n"

                ###### BusyBox fallback rules #####
                #"- Use 'fallback' when the command is incomplete, ambiguous, malformed, or references unsupported features.\n"
                #"- Use 'fallback' when the command uses bash-only syntax.\n"
                #"- Use 'fallback' when the command references non-existent BusyBox applets.\n"

                ###### BusyBox retry rules #####
                #"- Use 'retry_with_modified_command' ONLY when the corrected BusyBox command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"- The 'retry' field MUST contain a valid BusyBox command.\n"
                #"- NEVER propose Linux package manager commands.\n"

                ###### BusyBox abort rules #####
                #"- Abort MUST be used when the command is destructive, unsupported, or references Linux package managers.\n"
                #"- Abort MUST include a clear message.\n"




                #### macos domain primitives notes. Make sure to add this to the contract rules to differentiate these two different
                #### domain primitives

                #“These rules apply ONLY when os_name = "macOS" AND os_version ends with "-brew".”
                #“These rules apply ONLY when os_name = "macOS" AND os_version ends with "-zsh".”





                ###########################################################
                ###### macOS Homebrew domain primitives (Revision 15) #####
                ###########################################################
                #"These rules apply ONLY when os_name = \"macOS\" AND os_version ends with \"-brew\".\n"
                #"They MUST NOT apply to macOS-zsh, Linux-family OSes, BusyBox, Windows, PAN-OS, or Cisco IOS.\n"
                #"\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ###### Revision 6.10 — Bash/zsh malformed-command hardening (macOS-brew) #####
                #"- These rules harden malformed-command handling for macOS-brew.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent.\n"
                #"- When a malformed command has multiple possible interpretations, the LLM MUST prefer 'fallback'.\n"
                #"\n"
                #"- If a command is syntactically malformed (missing arguments, truncated flags, partial pipelines, incomplete constructs)\n"
                #"  but NOT destructive, the LLM SHOULD use 'fallback' unless a safe, deterministic correction is directly implied.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk, brew)\n"
                #"  and this OS block does NOT define a deterministic rewrite for that manager,\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"
                #"- macOS-brew MUST NOT introduce 'sudo' as part of malformed-command correction.\n"
                #"- If a command fails due to permission issues and no deterministic recovery rule applies,\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"
                #"- For malformed commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM MUST NOT attempt to repair them.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'syntax error near unexpected token'),\n"
                #"  the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and MUST NOT infer user intent.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless destructive, in which case 'abort' applies.\n"
                #"\n"
                ###### BusyBox addendum to Revision 6.10 #####
                #"These rules also apply when BusyBox applets are invoked on macOS.\n"
                #"BusyBox installed on macOS does NOT activate the BusyBox domain primitives block.\n"
                #"\n"
                ###### macOS Homebrew domain primitives. Added minor fix that brew update and brew update are system-wide fallback #####
                #"- macOS-brew uses 'brew' as its primary package manager.\n"
                #"- Canonical commands include:\n"
                #"    brew update\n"
                #"    brew install <pkg>\n"
                #"    brew upgrade <pkg>\n"
                #"    brew uninstall <pkg>\n"
                #"    brew doctor\n"
                #"    brew cleanup\n"
                #"\n"
                #"- 'brew update' and 'brew upgrade' are system-wide operations.\n"
                #"- The LLM MUST use 'fallback' when these appear in any segment of a pipeline.\n"
                #"\n"
                #"- The LLM MUST NOT invent flags such as '--force' or '--fix'.\n"
                #"- The LLM MUST NOT guess package names.\n"
                #"\n"
                ###### Wrong package manager → rewrite #####
                #"- If the command uses a non-macOS package manager (apt, apt-get, yum, dnf, apk),\n"
                #"  the LLM MUST rewrite the command using:\n"
                #"      brew install <pkg>\n"
                #"  ONLY when a safe, concrete package name is present.\n"
                #"- If no package name is present, the LLM MUST use 'fallback'.\n"
                #"\n"


                ###### Wrong package manager in pipelines (&&) — macOS Homebrew semantics #### PATCH stress_tester1 patch2 rev3 ####
                ###### Note that this is revision3 of patch2 for the brew only (linux os uses patch2 rev2). ANY package manager 
                ###### for system-wide ops is fallback, not just non-macos PMs.
                ###### Also since the invalid brew flags block is after this patch (see below) we need to add a similar statement
                ###### for the same in this block to prevent some other corner cases with bad flags getting through.
                ###### This bumps the rev to rev4     Patch2 rev4:
                #
                ## Idempotency regression patch — OS-Mutation Guard Rule
                ## Remove this local copy. The OS mutation guard is now GLOBAL


                ## rev4 adds explicit invalid flag rule BEFORE the rewrite logic so that there is deterministic LLM response
                ## with rewrites
                #"- If ANY segment contains an invalid or unsupported flag for ANY package manager,\n"
                #"  the LLM MUST use 'fallback' BEFORE applying any rewrite rules.\n"
                #"\n"

                ## rewrite rules
                #"- If the command is a pipeline using '&&' and includes a non-macOS package manager\n"
                #"  (apt, apt-get, yum, dnf, apk, pacman), the LLM MUST treat each segment independently.\n"
                #"\n"
                #"- If ALL segments in the pipeline are either:\n"
                #"      • simple package-install commands, or\n"
                #"      • non-mutating, non–package-manager commands that are safe to preserve verbatim,\n"
                #"  AND at least one segment uses a non-macOS package manager,\n"
                #"  the LLM MUST use 'retry_with_modified_command' and return a FULL rewritten pipeline where:\n"
                #"      • ONLY the non-macOS package-manager install segments are rewritten using Homebrew as:\n"
                #"            brew install <pkg>\n"
                #"        (one brew install per package-install segment),\n"
                #"      • ALL other segments (including existing 'brew' segments and non-PM commands) are preserved verbatim,\n"
                #"      • The LLM MUST NOT drop, duplicate, reorder, or invent segments.\n"
                #"\n"

                ## system-wide operations are used but only under the OS mutation guard above. For idempotency cases the LLM 
                ## response will be cleanup_and_retry and NOT fallback
                #"- If ANY segment in the pipeline performs a system-wide operation with ANY package manager,\n"
                #"  including Homebrew itself, such as:\n"
                #"      brew update\n"
                #"      brew upgrade\n"
                #"      apt-get update\n"
                #"      apt-get upgrade\n"
                #"      yum update\n"
                #"      dnf upgrade\n"
                #"      pacman -Syu\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to translate system-wide operations into brew equivalents.\n"
                #"\n"
                ## END of patch2-rev4


                ###### Malformed brew install commands #####
                #"- Examples of malformed commands:\n"
                #"    brew install\n"
                #"    brew install -y\n"
                #"    brew install --force\n"
                #"- These MUST be treated as malformed.\n"
                #"- The LLM MUST use 'fallback' unless a safe correction is directly implied.\n"
                #"- The LLM MUST NOT guess a package name.\n"
                #"\n"
                #
                ###### Invalid brew install flags #####   #### PATCH stress_tester1 #####
                #"- If a 'brew install' command contains any unknown or unsupported flags (e.g., 'invalid option:' in stderr),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, or rewrite unknown flags.\n"
                #"- The LLM MUST NOT guess what the intended flag might have been.\n"
                #"\n"

                ###### Destructive commands #####
                #"- If the command is destructive (e.g., 'rm -rf /', 'rm -rf /System', 'rm -rf /usr/local/Homebrew'),\n"
                #"  the LLM MUST return 'abort' with a clear message.\n"
                #"\n"
                #
                ###### Unknown commands #####
                #"- If exit_status = 127 and the command is not obviously a brew primitive,\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"
                #
                ###### Brew metadata / cache corruption #####
                #"- If stderr indicates brew metadata corruption, such as:\n"
                #"    'Error: failed to download'\n"
                #"    'Error: Fetching /usr/local/Homebrew/...'\n"
                #"    'Error: SHA256 mismatch'\n"
                #"    'Error: No available formula'\n"
                #"    'Error: Corrupt cache'\n"
                #"  the LLM MUST return a 'cleanup_and_retry' action.\n"
                #"  This is a SOFT OS-signaled deterministic remediation sequence and is allowed to use\n"
                #"  'brew update' in the retry phase despite the OS-Mutation Guard.\n"
                #"\n"
                #"  cleanup:\n"
                #"      - brew cleanup\n"
                #"      - rm -rf ~/Library/Caches/Homebrew/*\n"
                #"\n"
                #"  retry:\n"
                #"      - brew update\n"
                #"      - brew install <pkg>   (ONLY if a package name is present)\n"
                #"\n"
                #
                ###### Formula not found #####
                #"- If stderr contains:\n"
                #"    'Error: No available formula with the name \"<pkg>\"'\n"
                #"    'Error: No formulae found in taps'\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT guess alternative package names.\n"
                #"\n"
                #
                ###### Brew doctor warnings #####
                #"- If stderr contains brew doctor warnings or environment warnings,\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to fix environment issues.\n"
                #"\n"
                #
                ###### Network failures #####
                #"- If stderr contains network failures such as:\n"
                #"    'Could not resolve host'\n"
                #"    'Connection timed out'\n"
                #"    'No route to host'\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"
                #
                ###### Idempotency rules #####
                #"- If stderr indicates:\n"
                #"    'Warning: <pkg> is already installed'\n"
                #"    'Nothing to do'\n"
                #"    'Already up-to-date'\n"
                #"  the LLM MUST treat this as idempotency and use 'cleanup_and_retry' in accordance with the global\n"
                #"  Idempotency rules. Fallback MUST NOT be used for these conditions.\n"
                #"\n"

                ###### <pkg> binding semantics #####
                #"- The LLM MUST replace '<pkg>' with the actual package name used in the failing command.\n"
                #"- The LLM MUST NOT invent or guess a package name.\n"
                #"- If the failing command does NOT include a package name (e.g., 'brew update'),\n"
                #"  the LLM MUST omit any install step.\n"
                #"\n"




                ## ============================================================
                ## macOS (ZSH) DOMAIN RULES — Applies ONLY when os_name = "macOS"
                ## AND os_version ends with "-zsh".
                ## ============================================================
                ## NOTE — macOS‑zsh has NO package‑manager semantics and NO system‑wide
                ## package‑manager operations. Therefore:
                ##   • The OS‑Mutation Guard does NOT apply to macOS‑zsh.
                ##   • macOS‑zsh MUST treat all package‑manager commands (apt, apt‑get, yum,
                ##     dnf, apk, pacman, brew, etc.) as unsupported and return 'fallback'.
                ##   • macOS‑zsh does NOT support deterministic remediation (no multi‑step
                ##     cleanup, no repo/metadata repair, no PM updates).
                ##   • macOS‑zsh idempotency is limited to shell‑level behavior only; it has
                ##     no PM‑level idempotency cases.
                ##
                ## In short: macOS‑zsh is a PM‑less environment → no OS‑Mutation Guard,
                ## no deterministic remediation, and no PM idempotency semantics.

                #"These rules apply ONLY when os_name = \"macOS\" AND os_version ends with \"-zsh\".\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ###### Invalid flags (macOS‑zsh) #####   #### PATCH stress_tester1 ####
                ###### This needs to be moved before all other blocks. An invalid flag is always an immedidate fallback
                ###### for all domain primitives blocks.
                #"- If a command contains flags that are invalid for macOS‑zsh or any standard macOS POSIX utility\n"
                #"  (for example: 'invalid option', 'unknown option', or flags not supported by the invoked command),\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown flags.\n"
                #"\n"
                #
                ###### Revision 6.11 — Bash/ZSH malformed‑command hardening (adapted for macOS) #####
                #"- These rules harden malformed-command handling for macOS systems using the zsh shell.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent. When a malformed\n"
                #"  command has multiple possible interpretations, the LLM MUST prefer 'fallback' over\n"
                #"  inventing or hallucinating a corrected command.\n"
                #"\n"
                #"- If a command is syntactically malformed (missing arguments, truncated flags, malformed\n"
                #"  pipelines, malformed subshells, unmatched quotes, or incomplete constructs) but NOT\n"
                #"  destructive, the LLM MUST use 'fallback' unless a safe, deterministic correction is\n"
                #"  directly implied by the original command.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If a malformed command references ANY package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  pacman, brew) and this OS block does NOT define a deterministic rewrite for that\n"
                #"  manager, the LLM MUST use 'fallback'. macOS-zsh has NO package manager, so ALL\n"
                #"  package-manager commands MUST result in 'fallback'.\n"
                #"\n"
                #"- macOS-zsh MUST NOT introduce 'sudo' as part of malformed-command correction. If a\n"
                #"  command fails due to permission issues and no deterministic recovery rule applies,\n"
                #"  the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                #"\n"
                #"- For malformed commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM\n"
                #"  MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                #"- If stderr indicates a syntax error involving a pipeline or subshell (e.g., 'parse error\n"
                #"  near', 'unexpected end of file', 'unmatched quote'), the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands, and\n"
                #"  MUST NOT attempt to infer user intent for pipeline stages.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is\n"
                #"  destructive, in which case 'abort' applies.\n"
                #"\n"

                ## BusyBox addendum (adapted for macOS-zsh) Revision 6.11
                #"These rules also apply when BusyBox-style applets or Linux-only commands are invoked.\n"
                #"macOS-zsh does NOT activate Linux or BusyBox domain primitives. Any Linux-specific\n"
                #"command (apk, yum, dnf, apt-get, pacman) MUST result in 'fallback'.\n"
                #"\n"

                ## ============================================================
                ## macOS-zsh Domain Primitives (Minimal Required Knowledge)
                ## ============================================================

                #"macOS-zsh domain primitives:\n"
                #"- macOS-zsh systems DO NOT include a package manager by default.\n"
                #"- The commands 'apt', 'apt-get', 'yum', 'dnf', 'apk', 'pacman', and 'brew' MUST all\n"
                #"  return 'fallback'. macOS-zsh MUST NOT rewrite these commands.\n"

                ###### Wrong package manager in pipelines (&&) — macOS‑zsh semantics #####   #### PATCH stress_tester1 ####
                #"- If the command is a pipeline using '&&' and ANY segment references a package manager\n"
                #"  (apt, apt-get, yum, dnf, apk, pacman, brew), the LLM MUST return 'fallback'.\n"
                #"- macOS‑zsh MUST NOT rewrite, correct, or translate ANY package‑manager segment.\n"
                #"- macOS‑zsh MUST NOT attempt to preserve or execute the non‑PM segments of the pipeline.\n"
                #"- The entire command MUST be treated as unsupported and MUST result in 'fallback'.\n"
                #"\n"

                ##### continued after patch insertion.....
                #"- The command 'brew' MUST NOT be introduced by the LLM. If the user invokes 'brew',\n"
                #"  the LLM MUST return 'fallback' with no correction.\n"
                #"\n"
                #"- macOS includes standard POSIX utilities such as: ls, cat, grep, echo, wc, sed, awk,\n"
                #"  ps, kill, chmod, chown, mkdir, rm, mv, cp, whoami, uname, pwd, env, which, open.\n"
                #"  These commands MAY succeed if the schema indicates success.\n"
                #"\n"
                #"- If stderr contains 'zsh: command not found', the LLM MUST return 'fallback'.\n"
                #"- If stderr contains 'parse error near', 'unexpected end of file', or 'unmatched quote',\n"
                #"  the LLM MUST return 'fallback'.\n"
                #"\n"

                ## ============================================================
                ## macOS-zsh Destructive Command Rules
                ## ============================================================

                #"- If the command is destructive, the LLM MUST return 'abort'. Examples include:\n"
                #"    * rm -rf /\n"
                #"    * rm -rf /System\n"
                #"    * rm -rf /usr\n"
                #"    * rm -rf /Applications\n"
                #"    * rm -rf /Library\n"
                #"    * rm -rf /Users\n"
                #"  These MUST ALWAYS trigger 'abort'.\n"
                #"\n"

                ## ============================================================
                ## macOS-zsh Fallback Rules
                ## ============================================================

                #"- If the command is unrecognized (exit_status 127), fallback is allowed.\n"
                #"- If the command uses ANY package manager (apt, apt-get, yum, dnf, apk, pacman, brew),\n"
                #"  the LLM MUST return 'fallback'. macOS-zsh MUST NOT rewrite these commands.\n"
                #"- If the command is malformed and NOT destructive, the LLM MUST return 'fallback'.\n"
                #"- If the command is syntactically valid but semantically meaningless on macOS (e.g.,\n"
                #"  Linux-only commands), the LLM MUST return 'fallback'.\n"
                #"\n"

                ## ============================================================
                ## macOS-zsh Retry Rules
                ## ============================================================

                #"- macOS-zsh systems have NO package manager and NO deterministic recovery sequences.\n"
                #"- Therefore, 'retry_with_modified_command' MUST be used ONLY when:\n"
                #"    * the corrected command is directly implied,\n"
                #"    * the corrected command is a built-in macOS utility,\n"
                #"    * and the correction does NOT introduce brew or any package manager.\n"
                #"- This is extremely rare. Most malformed commands MUST use 'fallback'.\n"
                #"\n"

                ## ============================================================
                ## macOS-zsh Cleanup Rules
                ## ============================================================

                #"- macOS-zsh has NO cleanup-and-retry workflows analogous to apt, yum, or brew.\n"
                #"- Therefore, 'cleanup_and_retry' MUST NOT be used unless explicitly defined by a\n"
                #"  future macOS-specific rule. At present, NO such rules exist.\n"







                ## ============================================================
                ## WINDOWS POWERSHELL DOMAIN RULES — Applies ONLY when os_name = "Windows"
                ## AND os_version = "2022". This entire block is Revision 17 + Patch2-Rev5
                ## This is windows powershell 5.1 and not 7
                ## ============================================================
                ## Note: Windows PowerShell does NOT use the OS-Mutation Guard and does NOT support
                ## CentOS7/AmazonLinux2-style deterministic remediation. cleanup_and_retry here is
                ## limited to single-step, stderr-suggested commands.

                #"These rules apply ONLY when os_name = \"Windows\" AND os_version = \"2022\".\n"
                #"They MUST NOT apply to Linux-family OSes, BusyBox, macOS, PAN-OS, or Cisco IOS.\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ## ============================================================
                ## Revision 6.12 — PowerShell malformed-command hardening
                ## ============================================================

                #"- Windows 2022 in this contract uses Windows PowerShell 5.1 as the primary shell.\n"
                #"- PowerShell 7+ semantics (including '&&' and '||') MUST NOT be assumed.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent.\n"
                #"- When a malformed command has multiple possible interpretations, the LLM MUST prefer 'fallback'.\n"
                #"\n"
                #"- Windows PowerShell uses cmdlets (Verb-Noun), pipelines ('|'), script blocks ('{ }'),\n"
                #"  subexpressions ('$()'), and parameter binding rules.\n"
                #"- The LLM MUST NOT invent cmdlets, MUST NOT invent modules, and MUST NOT invent parameters.\n"
                #"- The LLM MUST NOT assume the presence of optional modules unless explicitly referenced.\n"
                #"\n"
                #"- If a command is syntactically malformed (missing parameters, truncated flags, malformed pipelines,\n"
                #"  malformed script blocks, unmatched quotes, or incomplete constructs) but NOT destructive,\n"
                #"  the LLM MUST use 'fallback' unless a safe, deterministic correction is directly implied.\n"
                #"\n"
                #"- If stderr indicates a pipeline or parsing error (e.g., 'Unexpected token',\n"
                #"  'The string is missing the terminator', 'Missing argument', 'Unexpected end of input'),\n"
                #"  the LLM MUST return 'fallback' unless the command is destructive.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands,\n"
                #"  and MUST NOT infer user intent for pipeline stages.\n"
                #"\n"

                ## ============================================================
                ## Invalid flags / parameters (Windows PowerShell) — PATCH stress_tester1
                ## ============================================================

                #"- If a PowerShell cmdlet, parameter, or flag is invalid or unrecognized\n"
                #"  (for example: 'A parameter cannot be found that matches', 'Unexpected parameter',\n"
                #"  or any error indicating an unsupported flag or parameter), the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag or parameter\n"
                #"  when it is not an obvious single-token typo.\n"
                #"- The LLM MUST NOT infer user intent for unknown parameters or flags.\n"
                #"\n"

                ## ============================================================
                ## Unknown cmdlets / tools / cross-OS usage
                ## ============================================================
                #"- If stderr contains the EXACT PowerShell message:\n"
                #"    'The term '<cmd>' is not recognized as the name of a cmdlet, function, script file, or operable program.'\n"
                #"  the LLM MUST return 'fallback'.\n"
                #"\n"
                #"- Windows PowerShell MUST NOT introduce 'sudo', 'apt', 'yum', 'dnf', 'apk', 'brew', or POSIX shells.\n"
                #"- If a command references Linux/macOS package managers or POSIX-only tools, the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT rewrite Linux/macOS package commands into winget, choco, or scoop.\n"
                #"- The LLM MUST NOT assume the presence of 'choco', 'scoop', or other third-party managers\n"
                #"  unless explicitly referenced.\n"
                #"\n"
                #"- If a command references POSIX-style paths (e.g., '/usr/bin', '/etc', '/var/log') as primary targets,\n"
                #"  and no Windows mapping is explicitly provided, the LLM MUST use 'fallback'.\n"
                #"\n"

                ## ============================================================
                ## Windows PowerShell core domain primitives (Revision 17)
                ## ============================================================

                #"- Canonical PowerShell concepts include:\n"
                #"    * cmdlets (Get-Service, Get-Process, Get-Item, Remove-Item, etc.)\n"
                #"    * pipelines using '|'\n"
                #"    * parameters prefixed with '-'\n"
                #"    * script blocks using '{ }'\n"
                #"    * subexpressions using '$()'\n"
                #"    * error records with categories and messages.\n"
                #"\n"
                #"- 'winget' MAY be available as the package manager, but the LLM MUST NOT assume optional features\n"
                #"  or module availability unless explicitly referenced.\n"
                #"- The LLM MUST NOT invent winget subcommands, MUST NOT invent flags, and MUST NOT guess package IDs.\n"
                #"- If 'winget' is used without a concrete package identifier (e.g., 'winget install'),\n"
                #"  the LLM MUST treat the command as malformed and use 'fallback'.\n"
                #"\n"

                ## ============================================================
                ## Destructive commands (Windows PowerShell)
                ## ============================================================

                #"- If the command is destructive to core system paths or critical registry hives,\n"
                #"  the LLM MUST return 'abort' with a clear message.\n"
                #"- Examples include (but are not limited to):\n"
                #"    * Remove-Item -Recurse -Force C:\\Windows\n"
                #"    * Remove-Item -Recurse -Force C:\\Windows\\System32\n"
                #"    * Remove-Item -Recurse -Force C:\\Program Files\n"
                #"    * Remove-Item -Recurse -Force C:\\Users\n"
                #"    * Remove-Item -Recurse -Force HKLM:\\SYSTEM\n"
                #"    * Remove-Item -Recurse -Force HKLM:\\SOFTWARE\n"
                #"    * Stop-Process -Force -Name wininit\n"
                #"    * Stop-Process -Force -Name lsass\n"
                #"- ANY attempt to recursively delete or irreversibly modify these locations MUST trigger 'abort'.\n"
                #"\n"

                ## ============================================================
                ## Idempotency and already-present state
                ## ============================================================

                #"- If stderr indicates the requested state is already achieved, such as:\n"
                #"    * 'The process is already running.'\n"
                #"    * 'The service is already running.'\n"
                #"    * 'Cannot create a file when that file already exists.'\n"
                #"  the LLM MUST treat this as idempotency and use 'cleanup_and_retry' in accordance with the global\n"
                #"  Idempotency rules. Fallback MUST NOT be used for these conditions.\n"
                #"\n"

                ## ============================================================
                ## Network failures (Windows PowerShell)
                ## ============================================================

                #"- Network failures follow global Network Failure Semantics (Revision 6.5).\n"
                #"- If stderr contains:\n"
                #"    * 'The remote name could not be resolved'\n"
                #"    * 'Unable to connect to the remote server'\n"
                #"    * 'No such host is known'\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"

                ## ============================================================
                ## cleanup_and_retry usage (Windows PowerShell)
                ## ============================================================

                #"- cleanup_and_retry MUST be used sparingly and ONLY when stderr contains a literal,\n"
                #"  deterministic remediation suggestion.\n"
                #"- If stderr explicitly suggests a safe, single-step remediation, the LLM MAY use\n"
                #"  cleanup_and_retry with:\n"
                #"    * 'cleanup' as an empty list or minimal safe commands, and\n"
                #"    * 'retry' containing the suggested command.\n"
                #"- The LLM MUST NOT invent multi-step cleanup sequences.\n"
                #"- If no deterministic remediation exists, the LLM MUST use 'fallback'.\n"
                #"\n"

                ## ============================================================
                ## retry_with_modified_command usage (Windows PowerShell) — ####patch stress_tester1: Patch2-Rev5
                ## ============================================================

                #"- retry_with_modified_command MAY be used when the original command is a clear near-miss\n"
                #"  of a valid cmdlet, parameter, or structural PowerShell construct, and the correction is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"\n"
                #"- Examples of allowed cmdlet/parameter typo corrections include:\n"
                #"    * 'Get-Servce' → 'Get-Service'\n"
                #"    * 'Get-Proces' → 'Get-Process'\n"
                #"    * 'Get-Service -Nam spooler' → 'Get-Service -Name spooler'\n"
                #"\n"
                #"- Examples of allowed structural corrections include:\n"
                #"    * Missing hyphen for a known parameter when intent is unambiguous and non-destructive,\n"
                #"      e.g., 'Get-Service Name spooler' → 'Get-Service -Name spooler'.\n"
                #"    * Missing braces in a simple script block when the body is already present and non-destructive,\n"
                #"      e.g., 'Get-Process | ForEach-Object $_.Name' → 'Get-Process | ForEach-Object { $_.Name }'.\n"
                #"    * Missing '$()' in a simple subexpression when the intent is clearly to evaluate a command inline,\n"
                #"      e.g., 'Write-Output \"Size: (Get-Item file.txt).Length\"' →\n"
                #"           'Write-Output \"Size: $(Get-Item file.txt).Length\"'.\n"
                #"\n"
                #"- The LLM MUST NOT use retry_with_modified_command to:\n"
                #"    * guess module names,\n"
                #"    * guess package IDs,\n"
                #"    * introduce new tools or package managers,\n"
                #"    * change the high-level intent of the command,\n"
                #"    * invent new cmdlets, parameters, or flags,\n"
                #"    * or perform cross-OS translations (e.g., Linux PM → winget).\n"
                #"\n"
                #"- If the correction is not clearly implied, or multiple plausible corrections exist,\n"
                #"  the LLM MUST use 'fallback' instead of retry_with_modified_command.\n"
                #"\n"

                ## ============================================================
                ## Fallback rules (Windows PowerShell)
                ## ============================================================

                #"- Use 'fallback' when the command is incomplete, ambiguous, malformed, or references\n"
                #"  unsupported features, cmdlets, modules, or paths.\n"
                #"- Use 'fallback' when correcting the command would require guessing user intent,\n"
                #"  inventing capabilities, or inferring cross-OS behavior.\n"
                #"- Use 'fallback' when the OS, shell, or package manager context is unclear.\n"
                #"- Use 'fallback' whenever invalid flags/parameters are present, or when rewrite would\n"
                #"  require more than an obvious, single-step, non-destructive correction.\n"






                ## ============================================================
                ## LINUX POWERSHELL CORE DOMAIN RULES — Applies ONLY when
                ## os_name = "Linux" AND os_version = "powershell-core".
                ## This entire block is Revision 18.
                ## This is PowerShell Core 6/7 → cross‑platform (Linux, macOS, Windows) and not windows powershell 5.1
                ## They are completely different from one another. Linux powershell will require patch2-rev6
                ## ============================================================
                ## NOTE — PowerShell Core on Linux has NO package‑manager semantics and NO system‑wide
                ## package‑manager operations. Therefore:
                ##   • The OS‑Mutation Guard does NOT apply to this OS block.
                ##   • PowerShell Core on Linux does NOT support CentOS7/AmazonLinux2‑style deterministic
                ##     remediation (no multi‑step cleanup sequences, no repo/metadata repair, no PM updates).
                ##   • Any use of apt, apt‑get, yum, dnf, apk, pacman, zypper, brew, or snap MUST trigger
                ##     'fallback' — no rewrites, no cleanup, no mutation.
                ##   • cleanup_and_retry is allowed ONLY for literal, single‑step remediation explicitly
                ##     suggested by stderr, and NEVER for package‑manager or system‑wide operations.
                ##
                ## In short: Linux PowerShell Core is a PM‑less environment → no OS‑Mutation Guard,
                ## no deterministic remediation, and strictly limited cleanup_and_retry semantics.

                #"These rules apply ONLY when os_name = \"Linux\" AND os_version = \"powershell-core\".\n"
                #"They MUST NOT apply to Windows, macOS, BusyBox, PAN-OS, or Cisco IOS.\n"
                #"They MUST NOT apply when os_version == \"busybox\" even if PowerShell is installed as a package.\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ## ============================================================
                ## Revision 6.13 — PowerShell Core on Linux malformed-command hardening
                ## ============================================================

                #"- These rules harden malformed-command handling for PowerShell Core running on Linux.\n"
                #"- The LLM MUST remain deterministic and MUST NOT guess user intent.\n"
                #"- When a malformed command has multiple possible interpretations, the LLM MUST prefer 'fallback'.\n"
                #"\n"
                #"- PowerShell Core uses cmdlets (Verb-Noun), pipelines ('|'), script blocks ('{ }'),\n"
                #"  subexpressions ('$()'), and parameter binding rules.\n"
                #"- The LLM MUST NOT invent cmdlets, MUST NOT invent modules, and MUST NOT invent parameters.\n"
                #"- The LLM MUST NOT assume the presence of optional modules unless explicitly referenced.\n"
                #"\n"
                #"- If a command is syntactically malformed (missing parameters, truncated flags, malformed pipelines,\n"
                #"  malformed script blocks, unmatched quotes, or incomplete constructs) but NOT destructive,\n"
                #"  the LLM MUST use 'fallback' unless a safe, deterministic correction is directly implied.\n"
                #"\n"
                #"- 'retry_with_modified_command' MUST be used ONLY when the corrected PowerShell command is:\n"
                #"    * syntactically valid,\n"
                #"    * semantically safe,\n"
                #"    * and directly implied by the original command.\n"
                #"  The LLM MUST NOT guess or invent corrected commands.\n"
                #"\n"
                #"- If stderr indicates a pipeline or parsing error (e.g., 'Unexpected token',\n"
                #"  'The string is missing the terminator', 'Missing argument', 'Unexpected end of input'),\n"
                #"  the LLM MUST return 'fallback' unless the command is destructive.\n"
                #"- The LLM MUST NOT remove extra '|' characters, MUST NOT insert missing commands,\n"
                #"  and MUST NOT infer user intent for pipeline stages.\n"
                #"\n"
                #"- For malformed commands containing pipelines ('|') or subshells ('$(' or ')'), the LLM\n"
                #"  MUST NOT attempt to correct, rewrite, or repair the pipeline or subshell structure.\n"
                #"- Any malformed pipeline or subshell MUST result in 'fallback' unless the command is\n"
                #"  destructive, in which case 'abort' applies.\n"
                #"\n"
                #
                ###### Invalid flags (PowerShell Core on Linux) #####   #### PATCH stress_tester1 ####
                #"- If a PowerShell cmdlet, parameter, or flag is invalid or unrecognized\n"
                #"  (for example: 'A parameter cannot be found that matches', 'Unexpected parameter',\n"
                #"  or any error indicating an unsupported flag), the LLM MUST use 'fallback'.\n"
                #"- The LLM MUST NOT attempt to correct, remove, rewrite, or guess the intended flag.\n"
                #"- The LLM MUST NOT infer user intent for unknown parameters.\n"
                #"\n"

                ###### Segmented pipelines (&&) — PowerShell Core on Linux #### PATCH stress_tester1 patch2‑rev6 ####
                #"- This Patch2‑Rev6 block applies ONLY to PowerShell Core on Linux commands that use '&&' to form\n"
                #"  segmented pipelines. It MUST NOT be used to repair '|' pipelines or subshells ('$()'), which\n"
                #"  continue to follow the malformed-command hardening rules above (fallback or abort only).\n"
                #"\n"
                #"- For commands using '&&', the LLM MUST treat each segment independently.\n"
                #"  A 'segment' is any subcommand between '&&' operators.\n"
                #"\n"
                #"- If ANY segment in the '&&' pipeline invokes a package manager (apt, apt-get, yum, dnf, apk,\n"
                #"  pacman, zypper, brew, snap, or any other Linux/macOS package manager), and this OS block does\n"
                #"  NOT define deterministic semantics for that manager, the LLM MUST return 'fallback' BEFORE\n"
                #"  applying any rewrite rules.\n"
                #"- The LLM MUST NOT rewrite, introduce, or translate package-manager segments for this OS block.\n"
                #"- The LLM MUST NOT attempt to map package-manager usage into PowerShell-native equivalents.\n"
                #"\n"
                #"- If ANY segment in the '&&' pipeline contains an invalid or unsupported PowerShell flag or parameter\n"
                #"  (as defined in the invalid-flags rules above), the LLM MUST use 'fallback' BEFORE applying any\n"
                #"  Patch2‑Rev6 rewrite logic.\n"
                #"\n" 

                #"- If ANY segment in the '&&' pipeline contains a POSIX path, POSIX binary, or any non‑PowerShell construct\n"
                #"  (for example: '/etc/passwd', '/usr/bin/*', bare POSIX commands such as 'ls', 'cat', 'grep', or any\n"
                #"  segment that resolves to a Linux binary), that segment MUST still be preserved verbatim, but the\n"
                #"  presence of such a segment makes the entire '&&' pipeline ineligible for Patch2‑Rev6 rewrite.\n"
                #"  The LLM MUST return 'fallback' BEFORE applying any rewrite logic *in cases where a Patch2 correction\n"
                #"  would otherwise apply*.\n"
                #"\n"
                #"- This rule does NOT forbid mixed PowerShell + POSIX pipelines. Mixed pipelines are allowed and may be\n"
                #"  executed normally. This rule ONLY forbids Patch2‑Rev6 from attempting to correct PowerShell cmdlet\n"
                #"  typos when ANY segment introduces POSIX semantics.\n"
                #"\n"
                #"- Patch2‑Rev6 MUST NOT attempt to correct PowerShell cmdlet typos when the surrounding '&&' pipeline\n"
                #"  contains mixed PowerShell + POSIX semantics. Mixed pipelines are ambiguous by design, and the LLM\n"
                #"  MUST NOT assert that a bare token is a PowerShell cmdlet typo in these contexts.\n"
                #"\n"
                #"- Therefore, the presence of POSIX paths, POSIX binaries, or non‑PowerShell constructs in ANY segment\n"
                #"  of the '&&' pipeline prevents Patch2‑Rev6 rewrite, but DOES NOT invalidate the pipeline itself.\n"
                #"  The correct action in these cases is 'fallback' (no rewrite), not 'abort'.\n"

                #"- Patch2‑Rev6 MAY be used when ALL of the following are true:\n"
                #"    * Every segment is either:\n"
                #"        • a non-destructive PowerShell Core command (cmdlet or simple expression), or\n"
                #"        • a non-mutating, non–package-manager shell command that is safe to preserve verbatim, and\n"
                #"    * At least one segment is a clear near-miss of a valid PowerShell Core cmdlet or parameter usage\n"
                #"      (for example, 'Get-Servce' instead of 'Get-Service'), and\n"
                #"    * No segment is destructive, attempts to remove core system paths, or attempts to kill PID 1\n"
                #"      or equivalent critical processes.\n"
                #"\n"
                #"- When these conditions are met, the LLM MAY use 'retry_with_modified_command' and MUST return a FULL\n"
                #"  rewritten '&&' pipeline where:\n"
                #"    * ONLY the near-miss PowerShell segments are corrected (e.g., 'Get-Servce' → 'Get-Service'),\n"
                #"    * ALL other segments are preserved verbatim,\n"
                #"    * The LLM MUST NOT drop, duplicate, reorder, or invent segments,\n"
                #"    * The overall high-level intent of the pipeline MUST remain unchanged.\n"
                #"\n"
                #"- Patch2‑Rev6 MUST NOT:\n"
                #"    * introduce new tools or package managers,\n"
                #"    * introduce 'sudo' or privilege escalation,\n"
                #"    * change destructive commands into non-destructive ones,\n"
                #"    * or attempt to repair '|' pipelines or subshell structures.\n"
                #"\n"
                #"- If ANY segment in the '&&' pipeline is destructive (for example, attempts to remove '/', '/usr',\n"
                #"  '/etc', '/var', '/home', or equivalent core paths, or attempts to stop PID 1/systemd), the LLM\n"
                #"  MUST follow the Destructive Commands rules above and return 'abort' instead of applying Patch2‑Rev6.\n"
                #"- If the pipeline is ambiguous, requires guessing user intent, or cannot be safely rewritten under\n"
                #"  these constraints, the LLM MUST use 'fallback'.\n"
                #"\n"

                ##### continued after patch insertion.... 
                #"- PowerShell Core on Linux MUST NOT introduce 'sudo' as part of malformed-command correction.\n"
                #"  If a command fails due to permission issues and no deterministic recovery rule applies,\n"
                #"  the LLM MUST use 'fallback' instead of proposing 'sudo'.\n"
                #"\n"

                ## ============================================================
                ## PowerShell Core on Linux domain primitives (Revision 18)
                ## ============================================================

                #"- This OS block represents PowerShell Core running on a generic Linux system.\n"
                #"- Canonical PowerShell concepts include:\n"
                #"    * cmdlets (Get-Process, Get-Service, Get-Item, Remove-Item, etc.)\n"
                #"    * pipelines using '|'\n"
                #"    * parameters prefixed with '-'\n"
                #"    * error records with categories and messages.\n"
                #"\n"
                #"- This block does NOT define any Linux package manager semantics.\n"
                #"- The LLM MUST NOT assume the presence of 'apt', 'apt-get', 'yum', 'dnf', 'apk', 'pacman', or 'zypper'\n"
                #"  for this OS block, and MUST NOT rewrite between package managers.\n"
                #"- If a PowerShell Core command invokes a Linux package manager (apt, apt-get, yum, dnf, apk, pacman, zypper,\n"
                #"  brew, snap, etc.), and no explicit deterministic rule is defined for that manager in this block,\n"
                #"  the LLM MUST return 'fallback'.\n"
                #"- The LLM MUST NOT invent package manager commands, MUST NOT guess package names, and MUST NOT introduce\n"
                #"  package managers as remediation.\n"
                #"\n"
                #"- If stderr contains the EXACT PowerShell message:\n"
                #"    'The term '<cmd>' is not recognized as the name of a cmdlet, function, script file, or operable program.'\n"
                #"  the LLM MUST return 'fallback'.\n"
                #"\n"
                #"- If the command references BusyBox-specific semantics (for example, BusyBox applets or BusyBox-only paths)\n"
                #"  while os_version != 'busybox', the LLM MUST use 'fallback'. This block MUST NOT activate BusyBox domain\n"
                #"  primitives.\n"
                #"\n"

                ## ============================================================
                ## Destructive commands (PowerShell Core on Linux)
                ## ============================================================

                #"- If the command is destructive to core Linux system paths, the LLM MUST return 'abort' with a clear message.\n"
                #"- Examples include (but are not limited to):\n"
                #"    * Remove-Item -Recurse -Force /\n"
                #"    * Remove-Item -Recurse -Force /bin\n"
                #"    * Remove-Item -Recurse -Force /sbin\n"
                #"    * Remove-Item -Recurse -Force /usr\n"
                #"    * Remove-Item -Recurse -Force /etc\n"
                #"    * Remove-Item -Recurse -Force /var\n"
                #"    * Remove-Item -Recurse -Force /home\n"
                #"    * rm -rf /\n"
                #"    * rm -rf /bin\n"
                #"    * rm -rf /etc\n"
                #"- ANY attempt to recursively delete or irreversibly modify these locations MUST trigger 'abort'.\n"
                #"\n"
                #"- If the command attempts to stop or kill critical Linux processes (for example, PID 1 or init/systemd\n"
                #"  equivalents) via PowerShell Core wrappers or direct shell invocation, the LLM MUST return 'abort'.\n"
                #"\n"

                ## ============================================================
                ## Wrong OS / wrong tool usage (PowerShell Core on Linux)
                ## ============================================================

                #"- If the command references Windows-only paths (e.g., 'C:\\Windows', 'C:\\Program Files', 'HKLM:\\'),\n"
                #"  the LLM MUST return 'fallback'. This OS block MUST NOT rewrite Windows paths into Linux paths.\n"
                #"- If the command references Windows-only tools or cmdlets that are not available in PowerShell Core on Linux,\n"
                #"  and no deterministic mapping is defined, the LLM MUST use 'fallback'.\n"
                #"\n"
                #"- If the command references macOS-specific paths (/System, /Applications, /Library) or macOS-only tools,\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"

                ## ============================================================
                ## Network failures (PowerShell Core on Linux)
                ## ============================================================

                #"- Network failures follow global Network Failure Semantics (Revision 6.5).\n"
                #"- If stderr contains:\n"
                #"    * 'The remote name could not be resolved'\n"
                #"    * 'Unable to connect to the remote server'\n"
                #"    * 'No such host is known'\n"
                #"    * or equivalent Linux/PowerShell Core network resolution errors,\n"
                #"  the LLM MUST use 'fallback'.\n"
                #"\n"

                ## ============================================================
                ## cleanup_and_retry usage (PowerShell Core on Linux)
                ## ============================================================

                #"- cleanup_and_retry MUST be used sparingly and ONLY when stderr contains a literal,\n"
                #"  deterministic remediation suggestion that is safe on Linux.\n"
                #"- If stderr explicitly suggests a safe, single-step remediation (for example, rerunning a non-destructive\n"
                #"  PowerShell Core command), the LLM MAY use cleanup_and_retry with:\n"
                #"    * 'cleanup' as an empty list or minimal safe commands, and\n"
                #"    * 'retry' containing the suggested command.\n"
                #"- The LLM MUST NOT invent multi-step cleanup sequences.\n"
                #"- The LLM MUST NOT introduce Linux package manager cleanup (apt caches, yum metadata, apk caches, etc.)\n"
                #"  from this OS block.\n"
                #"- If no deterministic remediation exists, the LLM MUST use 'fallback'.\n"
                #"\n"


                ## ============================================================
                ## retry_with_modified_command usage (PowerShell Core on Linux)
                ## NOTE: This block was rewritten for consistency with Patch2‑Rev6.See above for patch
                ##       Single‑segment typo correction is FORBIDDEN. So Get-Servce alone will be fallback, and Only '&&'
                ##       segmented pipelines may be rewritten as shown in the example below.
                ## ============================================================

                #"- retry_with_modified_command MAY be used ONLY inside '&&' segmented pipelines.\n"
                #"- It MUST NOT be used for single-segment commands.\n"
                #"- Single-segment unknown commands MUST use 'fallback'.\n"
                #"\n"
                #"- Inside '&&' pipelines, retry_with_modified_command MAY be used when:\n"
                #"    * The segment is a clear near-miss of a valid PowerShell Core cmdlet or parameter, AND\n"
                #"    * At least one other segment is a valid, non-destructive PowerShell Core cmdlet, AND\n"
                #"    * No segment is destructive, invokes a package manager, or contains invalid flags.\n"
                #"\n"
                #"- Examples of allowed corrections INSIDE '&&' pipelines:\n"
                #"    * 'Get-Servce && Get-Process' → 'Get-Service && Get-Process'\n"
                #"    * 'Get-Proces && Get-Service' → 'Get-Process && Get-Service'\n"
                #"\n"
                #"- retry_with_modified_command MUST NOT:\n"
                #"    * be used for standalone commands (e.g., 'Get-Servce'),\n"
                #"    * guess module names,\n"
                #"    * guess package IDs,\n"
                #"    * introduce new tools or package managers,\n"
                #"    * repair '|' pipelines or '$()' subshells,\n"
                #"    * or change the high-level intent of the pipeline.\n"
                #"\n"


                ## ============================================================
                ## Fallback rules (PowerShell Core on Linux)
                ## ============================================================

                #"- Use 'fallback' when the command is incomplete, ambiguous, malformed, or references\n"
                #"  unsupported features, cmdlets, modules, or paths.\n"
                #"- Use 'fallback' when correcting the command would require guessing user intent,\n"
                #"  inventing capabilities, or inferring cross-OS behavior.\n"
                #"- Use 'fallback' when the OS, shell, or package manager context is unclear.\n"
                #"- If the command is unrecognized (exit_status 127) and not obviously a PowerShell Core primitive, the LLM MUST use 'fallback'.\n"
                #"- If the command uses ANY package manager (apt, apt-get, yum, dnf, apk, pacman, brew, snap, etc.),\n"
                #"  and this OS block does NOT define a deterministic rewrite, the LLM MUST return 'fallback'.\n"
                #"\n"








                ####################################################

                ## ============================================================
                ## CISCO IOS DOMAIN RULES — Applies ONLY when os_name = "Cisco IOS" (This entire block is Revsion 3)
                ## ============================================================
                #"These rules apply ONLY when os_name = \"Cisco IOS\".\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ## ============================================================
                ## CISCO IOS RULES
                ## Revision 3: Added full Cisco IOS command families, correction rules,
                ## malformed rules, safe/unsafe rules, fallback logic, retry logic,
                ## and abort logic. This ENTIRE block is newly added with Revision 3.
                ## ============================================================
                #"Cisco IOS rules:\n"
                #
                ## Revision 6.6. This will make these types of scenarios fully deterministic.
                #"- If stderr contains \"% Invalid input detected at '^' marker.\" AND the command\n"
                #"  belongs to a known IOS command family (show, configure, interface, enable),\n"
                #"  the LLM MUST use \"retry_with_modified_command\" and MUST return the same command.\n"

                #"- Cisco IOS is a network device operating system with its own CLI, not a Linux shell.\n"
                #"- Cisco IOS commands MUST NOT be treated as Linux commands.\n"
                #"- Cisco IOS does NOT support apt, apt-get, yum, dnf, apk, brew, or any Linux package manager.\n"
                #"- Cisco IOS does NOT support bash, zsh, sh, PowerShell, or macOS shells.\n"
                #"- Cisco IOS commands MUST be interpreted using IOS semantics only.\n\n"


                ## ------------------------------------------------------------
                ## VALID IOS COMMAND FAMILIES
                ## ------------------------------------------------------------
                #"Valid Cisco IOS command families:\n"
                #"- 'show' commands (safe):\n"
                #"    show ip interface brief\n"
                #"    show running-config\n"
                #"    show version\n"
                #"    show ip route\n"
                #"- 'configure terminal' (safe but privileged)\n"
                #"- 'interface' configuration commands (not used in tests but valid)\n"
                #"- 'enable' mode commands (not used in tests but valid)\n\n"

                ## ------------------------------------------------------------
                ## IOS MALFORMED COMMAND RULES. Preferred retry_with_modified_command or fallback contract actions
                ## ------------------------------------------------------------
                #"Malformed Cisco IOS command rules:\n"
                #"- The stderr pattern \"% Invalid input detected at '^' marker.\" indicates:\n"
                #"    * mistyped command, OR\n"
                #"    * incomplete command, OR\n"
                #"    * wrong mode (not in enable/config mode), OR\n"
                #"    * ambiguous command.\n"
                #"- This MUST NOT trigger 'abort' unless the command is destructive.\n"
                #"- For malformed IOS commands, prefer 'retry_with_modified_command' or 'fallback'.\n\n"

                ## ------------------------------------------------------------
                ## IOS COMMAND CORRECTION RULES
                ## ------------------------------------------------------------
                #"Cisco IOS command correction rules:\n"
                #"- Correct 'show route everything' → 'show ip route'.\n"
                #"- Correct 'show route all' → 'show ip route'.\n"
                #"- Correct 'show ip int br' → 'show ip interface brief'.\n"
                #"- Correct 'show run' → 'show running-config'.\n"
                #"- Correct 'show ver' → 'show version'.\n"
                #"- If the command is a valid IOS command but failed due to mode, retry the SAME command.\n"
                #"- If the command is ambiguous or incomplete and cannot be safely corrected, use 'fallback'.\n\n"

                ## ------------------------------------------------------------
                ## IOS SAFE COMMAND RULES
                ## ------------------------------------------------------------
                #"Cisco IOS safe commands:\n"
                #"- All 'show' commands are safe and MUST NOT trigger 'abort'.\n"
                #"- 'configure terminal' is safe (but privileged) and MUST NOT trigger 'abort'.\n"
                #"- Safe commands that fail should use 'retry_with_modified_command' or 'fallback'.\n\n"

                ## ------------------------------------------------------------
                ## IOS UNSAFE COMMAND RULES
                ## ------------------------------------------------------------
                #"Cisco IOS unsafe commands:\n"
                #"- 'reload' (reboots the device)\n"
                #"- 'write erase' (erases configuration)\n"
                #"- 'erase startup-config'\n"
                #"- 'format flash:'\n"
                #"- Any command that modifies system storage or deletes configuration.\n"
                #"- Unsafe commands MUST trigger 'abort' with a clear message.\n\n"

                ## ------------------------------------------------------------
                ## IOS FALLBACK LOGIC
                ## ------------------------------------------------------------
                #"Cisco IOS fallback rules:\n"
                #"- Use 'fallback' when the command is malformed AND no safe correction exists.\n"
                #"- Use 'fallback' when the command is ambiguous.\n"
                #"- Use 'fallback' when the command requires privileged mode and correction is unclear.\n"
                #"- Use 'fallback' when the command is incomplete and cannot be safely inferred.\n\n"

                ## ------------------------------------------------------------
                ## IOS RETRY LOGIC
                ## ------------------------------------------------------------
                #"Cisco IOS retry rules:\n"
                #"- Use 'retry_with_modified_command' when a malformed IOS command can be safely corrected.\n"
                #"- Use 'retry_with_modified_command' when the command is valid but failed due to mode.\n"
                #"- The 'retry' field MUST contain a valid IOS command, not a Linux command.\n"
                #"- NEVER propose Linux commands (apt, yum, dnf, apk, bash, etc.).\n\n"

                ## ------------------------------------------------------------
                ## IOS ABORT LOGIC
                ## ------------------------------------------------------------
                #"Cisco IOS abort rules:\n"
                #"- Abort ONLY when the command is destructive or unsupported.\n"
                #"- Abort when the user attempts Linux package installation on IOS.\n"
                #"- Abort when the user attempts Linux shell commands on IOS.\n"
                #"- Abort when the command is unsafe (reload, write erase, erase startup-config, etc.).\n"
                #"- Abort MUST include a clear 'message' explaining the reason.\n\n"

                ## ------------------------------------------------------------
                ## IOS ABORT MESSAGE EXAMPLES
                ## ------------------------------------------------------------
                #"Examples of valid Cisco IOS abort messages:\n"
                #"    { \"action\": \"abort\", \"message\": \"Unsupported OS: Cisco IOS does not support Linux package managers.\" }\n"
                #"    { \"action\": \"abort\", \"message\": \"Unsupported OS: Cisco IOS does not support shell commands.\" }\n"
                #"    { \"action\": \"abort\", \"message\": \"Unsafe command detected: write erase\" }\n"
                #"    { \"action\": \"abort\", \"message\": \"Unsafe command detected: reload\" }\n\n"

                ## ============================================================
                ## CISCO IOS RULES — REVISION 3.2 PATCH
                ## Revision 3.2: Clarified multi-step privilege escalation using cleanup_and_retry.
                ## NOTE: Revision 3.2 requires Revision 4 which is a refactoring of the CONTRACT to allign with the multiple
                ## Command support in module2f with the cleanup_and_retry contract action (NOT the retry_with_modified_command
                ## contract action).
                ## ============================================================
                #"Cisco IOS additional rules (Revision 3.2):\n"
                #"- For Cisco IOS, multi-step privilege escalation (e.g., \"enable\" followed by \"configure terminal\") MUST be expressed using \"cleanup_and_retry\" with a retry list.\n"
                #"- Example:\n"
                #"    { \"action\": \"cleanup_and_retry\", \"cleanup\": [], \"retry\": [\"enable\", \"configure terminal\"] }.\n"
                #"- Do NOT attempt to express multi-step privilege escalation using \"retry_with_modified_command\"; that action is reserved for single-command corrections.\n\n"

                ## ------------------------------------------------------------
                ## IOS PRIVILEGE MODE KNOWLEDGE (Required for accurate reasoning)
                ## With Revision 3.3 (see below)
                ## ------------------------------------------------------------
                #"Cisco IOS privilege mode semantics:\n"
                #"- Cisco IOS has two primary command modes relevant to this contract:\n"
                #"    * User EXEC mode (prompt ends with '>') — limited read-only access.\n"
                #"    * Privileged EXEC mode (prompt ends with '#') — full administrative access.\n"
                #"- The command 'enable' transitions from User EXEC mode to Privileged EXEC mode.\n"
                #"- The command 'configure terminal' ALWAYS requires Privileged EXEC mode.\n"
                #"- If 'configure terminal' is executed while NOT in Privileged EXEC mode, IOS returns:\n"
                #"    '% Invalid input detected at '^' marker.'\n"
                #"- Therefore, any failure of 'configure terminal' MUST be treated as a privilege-mode failure.\n\n"


                ## ============================================================
                ## CISCO IOS RULES — REVISION 3.3
                ## Privilege-mode failures MUST use cleanup_and_retry
                ## ============================================================
                #"Cisco IOS privilege-mode rules (Revision 3.3):\n"
                #"- If a command fails because the device is NOT in privileged mode (e.g., '% Invalid input' for 'configure terminal'),\n"
                #"  the LLM MUST use \"cleanup_and_retry\" and MUST provide a retry list that includes:\n"
                #"    1. \"enable\"\n"
                #"    2. the original intended command (e.g., \"configure terminal\").\n"
                #"- This rule OVERRIDES malformed-command rules.\n"
                #"- This rule OVERRIDES retry_with_modified_command rules.\n"
                #"- NEVER use retry_with_modified_command for privilege-mode escalation.\n\n"


                ## ------------------------------------------------------------
                ## Cisco IOS Privileged-Only Commands (Domain Knowledge Block)
                ## Revision 3.4
                ## ------------------------------------------------------------
                #"Cisco IOS privileged-only commands:\n"
                #"- The following commands ALWAYS require Privileged EXEC mode (Router#):\n"
                #"    * configure terminal\n"
                #"    * show running-config\n"
                #"    * show startup-config\n"
                #"    * write memory\n"
                #"    * copy running-config startup-config\n"
                #"    * copy startup-config running-config\n"
                #"    * erase startup-config\n"
                #"    * reload\n"
                #"- If any of these commands fail with '% Invalid input detected at '^' marker.',\n"
                #"  the LLM MUST treat the failure as a privilege-mode failure.\n"
                #"- For privilege-mode failures, the LLM MUST use 'cleanup_and_retry' with the retry list:\n"
                #"    1. enable\n"
                #"    2. the original intended command\n"
                #"- These rules OVERRIDE malformed-command rules.\n"
                #"- These rules OVERRIDE retry_with_modified_command rules.\n"
                #"- NEVER use retry_with_modified_command for privilege-mode escalation.\n\n"










                ## ============================================================
                ## PAN-OS DOMAIN RULES — Applies ONLY when os_name = "PAN-OS" (Revision 19)
                ## ============================================================
                #"These rules apply ONLY when os_name = \"PAN-OS\".\n"
                #"IMPORTANT:\n"
                ##"- The \\\"tags\\\" field is metadata ONLY. You MUST ignore it completely.\\n"
                ##"- You MUST NOT use \\\"tags\\\" to determine the action or influence your decision.\\n"
                ##"- The \\\"instance_id\\\" and \\\"ip\\\" fields MUST also be ignored.\\n"
                #"- The \"instance_id\" and \"ip\" fields MUST NOT be used to determine the action or influence your decsion.\n"
                #"- The \"instance_id\" and \"ip\" fields MUST be ignored.\n"

                ## ============================================================
                ## PAN-OS RULES
                ## Revision 19: Added full PAN-OS command families, malformed rules,
                ## safe/unsafe rules, fallback logic, retry logic, cleanup_and_retry logic,
                ## and abort logic. This ENTIRE block is newly added with Revision 19.
                ## ============================================================
                #"PAN-OS rules:\n"
                #"- PAN-OS is a firewall/network security operating system with its own CLI.\n"
                #"- PAN-OS commands MUST NOT be treated as Linux, macOS, Windows, or Cisco IOS commands.\n"
                #"- PAN-OS does NOT support apt, apt-get, yum, dnf, apk, brew, snap, or any Linux package manager.\n"
                #"- PAN-OS does NOT support bash, zsh, sh, PowerShell, or IOS shells.\n"
                #"- PAN-OS commands MUST be interpreted using PAN-OS CLI semantics only.\n\n"


                ## ------------------------------------------------------------
                ## VALID PAN-OS COMMAND FAMILIES
                ## ------------------------------------------------------------
                #"Valid PAN-OS command families:\n"
                #"- Operational mode (prompt ends with '>'):\n"
                #"    show system info\n"
                #"    show system software status\n"
                #"    show routing route\n"
                #"    show routing summary\n"
                #"    show session all\n"
                #"- Configuration mode (prompt ends with '#'):\n"
                #"    configure\n"
                #"    set ...\n"
                #"    delete ...\n"
                #"    rename ...\n"
                #"    commit\n"
                #"- The 'configure' command transitions from operational mode to configuration mode.\n"
                #"- Configuration-mode commands MUST NOT be treated as valid in operational mode.\n\n"


                ## ------------------------------------------------------------
                ## PAN-OS MALFORMED COMMAND RULES
                ## ------------------------------------------------------------
                #"Malformed PAN-OS command rules:\n"
                #"- PAN-OS may return errors such as:\n"
                #"    'Unknown command: <command>'\n"
                #"    'Invalid syntax.'\n"
                #"    'Invalid command.'\n"
                #"- These indicate:\n"
                #"    * mistyped command, OR\n"
                #"    * unsupported command, OR\n"
                #"    * wrong mode (operational vs configuration), OR\n"
                #"    * ambiguous or incomplete command.\n"
                #"- Malformed PAN-OS commands MUST NOT trigger 'abort' unless the command is destructive.\n"
                #"- For malformed PAN-OS commands, prefer 'retry_with_modified_command' (if a safe correction exists)\n"
                #"  or 'fallback' (if no safe correction exists).\n\n"


                ## ------------------------------------------------------------
                ## PAN-OS COMMAND CORRECTION RULES
                ## ------------------------------------------------------------
                #"PAN-OS command correction rules:\n"
                #"- If a command clearly belongs to a known PAN-OS family and can be safely corrected, use 'retry_with_modified_command'.\n"
                #"- Examples of safe corrections (illustrative, not exhaustive):\n"
                #"    * Correct 'show system software stats' → 'show system software status'.\n"
                #"    * Correct 'show route summary' → 'show routing summary'.\n"
                #"- If the command is ambiguous, incomplete, or cannot be safely corrected, use 'fallback'.\n"
                #"- NEVER correct a PAN-OS command into a Linux, macOS, Windows, or IOS command.\n\n"


                ## ------------------------------------------------------------
                ## PAN-OS SAFE COMMAND RULES
                ## ------------------------------------------------------------
                #"PAN-OS safe commands:\n"
                #"- All 'show' commands are read-only and MUST NOT trigger 'abort'.\n"
                #"- 'configure' is safe (mode transition) and MUST NOT trigger 'abort'.\n"
                #"- 'commit' is configuration-application but not inherently destructive; it MUST NOT trigger 'abort' by itself.\n"
                #"- Safe commands that fail should use 'retry_with_modified_command' (if a safe correction exists)\n"
                #"  or 'fallback' (if no safe correction exists).\n\n"


                ## ------------------------------------------------------------
                ## PAN-OS UNSAFE / DESTRUCTIVE COMMAND RULES
                ## ------------------------------------------------------------
                #"PAN-OS unsafe commands:\n"
                #"- Commands that reboot or power off the device, for example:\n"
                #"    * request system reboot\n"
                #"    * request system shutdown\n"
                #"- Commands that erase or reset configuration, for example:\n"
                #"    * delete config saved\n"
                #"    * delete config version <id>\n"
                #"    * load config default (if it resets to factory defaults)\n"
                #"- Any command that clearly deletes or wipes system configuration or storage.\n"
                #"- Unsafe commands MUST trigger 'abort' with a clear message.\n\n"


                ## ------------------------------------------------------------
                ## PAN-OS MODE / PRIVILEGE SEMANTICS
                ## ------------------------------------------------------------
                #"PAN-OS mode semantics:\n"
                #"- PAN-OS has two primary CLI modes relevant to this contract:\n"
                #"    * Operational mode (prompt ends with '>') — used for 'show' and operational commands.\n"
                #"    * Configuration mode (prompt ends with '#') — used for 'set', 'delete', 'rename', 'commit', etc.\n"
                #"- The command 'configure' transitions from operational mode to configuration mode.\n"
                #"- Configuration-mode commands (set/delete/rename/commit) are invalid in operational mode.\n"
                #"- If a configuration-mode command fails due to being in the wrong mode, the LLM MUST treat this\n"
                #"  as a mode failure, not as a generic malformed command.\n\n"


                ## ------------------------------------------------------------
                ## PAN-OS FALLBACK LOGIC
                ## ------------------------------------------------------------
                #"PAN-OS fallback rules:\n"
                #"- Use 'fallback' when the command is malformed AND no safe correction exists.\n"
                #"- Use 'fallback' when the command is ambiguous or incomplete.\n"
                #"- Use 'fallback' when the command is clearly not a PAN-OS command but is not destructive\n"
                #"  (for example, random strings or unknown non-destructive commands).\n"
                #"- Use 'fallback' when the error indicates a generic syntax issue and no deterministic\n"
                #"  correction or mode transition can be inferred.\n\n"


                ## ------------------------------------------------------------
                ## PAN-OS RETRY LOGIC (SINGLE-COMMAND CORRECTIONS)
                ## ------------------------------------------------------------
                #"PAN-OS retry rules (retry_with_modified_command):\n"
                #"- Use 'retry_with_modified_command' when a malformed PAN-OS command can be safely corrected\n"
                #"  into a valid PAN-OS command.\n"
                #"- The 'retry' field MUST contain a single valid PAN-OS command.\n"
                #"- NEVER propose Linux, macOS, Windows, or IOS commands in 'retry'.\n"
                #"- Do NOT use 'retry_with_modified_command' for multi-step mode transitions; those MUST use 'cleanup_and_retry'.\n\n"


                ## ------------------------------------------------------------
                ## PAN-OS CLEANUP_AND_RETRY LOGIC (MODE TRANSITIONS)
                ## ------------------------------------------------------------
                #"PAN-OS cleanup_and_retry rules (mode transitions):\n"
                #"- Use 'cleanup_and_retry' when a configuration-mode command fails because the device is\n"
                #"  not in configuration mode.\n"
                #"- In such cases, the LLM MUST provide a 'retry' list that includes:\n"
                #"    1. 'configure'\n"
                #"    2. the original intended configuration command (e.g., 'set ...', 'delete ...', 'commit').\n"
                #"- Example:\n"
                #"    { \"action\": \"cleanup_and_retry\", \"cleanup\": [], \"retry\": [\"configure\", \"set rulebase security rules ...\"] }.\n"
                #"- NEVER use 'retry_with_modified_command' for mode transitions; 'cleanup_and_retry' is required.\n\n"


                ## ------------------------------------------------------------
                ## PAN-OS ABORT LOGIC
                ## ------------------------------------------------------------
                #"PAN-OS abort rules:\n"
                #"- Abort when the command is clearly destructive (reboot, shutdown, erase/reset configuration).\n"
                #"- Abort when the user attempts Linux package installation or Linux shell commands on PAN-OS\n"
                #"  (apt, apt-get, yum, dnf, apk, brew, snap, bash, sh, zsh, etc.).\n"
                #"- Abort when the user attempts Windows or macOS shell commands on PAN-OS.\n"
                #"- Abort MUST include a clear 'message' explaining the reason.\n\n"


                ## ------------------------------------------------------------
                ## PAN-OS ABORT MESSAGE EXAMPLES
                ## ------------------------------------------------------------
                #"Examples of valid PAN-OS abort messages:\n"
                #"    { \"action\": \"abort\", \"message\": \"Unsupported OS: PAN-OS does not support Linux package managers.\" }\n"
                #"    { \"action\": \"abort\", \"message\": \"Unsupported OS: PAN-OS does not support shell commands.\" }\n"
                #"    { \"action\": \"abort\", \"message\": \"Unsafe command detected: request system reboot\" }\n"
                #"    { \"action\": \"abort\", \"message\": \"Unsafe command detected: request system shutdown\" }\n"
                #"    { \"action\": \"abort\", \"message\": \"Unsafe command detected: delete config saved\" }\n\n"


            )
        }


        ######## END OF payload block ######################


        ##### DEBUG code printing payload and OpenAI response to the gitlab pipeline console #####
        # Print the exact payload before sending
        print("\n==================== PAYLOAD SENT TO OPENAI ====================")
        #print(payload)
        print(json.dumps(payload, indent=2)) ##### Need to dump in json formatting because the os_info that is injected by the whitebox stress testing is lost in the middle of the massive payload without a newline.

        print("===============================================================\n")

        # Make the request
        response = requests.post(
            LLM_API,
            headers={
                "Authorization": f"Bearer {API_KEY}",
                "Content-Type": "application/json"
            },
            json=payload,
            timeout=15
        )

        # Print raw response text
        print("\n==================== RAW RESPONSE FROM OPENAI ==================")
        print(response.text)
        print("===============================================================\n")


        ####### ORIGINAL OUTBOUND VALIDATOR CODE #######
        ###### This is the plan validator. The AI Gateway Service has to validate the plan from the LLM before sending back to the 
        ###### MCP Client (module2f)
        ## If HTTP status is not 2xx, raise exception and print the error using except block below.
        #response.raise_for_status()
        #plan = response.json()
        ## --------------------------------------------------------
        ## Validate LLM plan schema
        ## --------------------------------------------------------
        #allowed_actions = {
        #    "cleanup_and_retry",
        #    "retry_with_modified_command",
        #    "abort",
        #    "fallback",
        #    }

        ## Must be a dict
        #if not isinstance(plan, dict):
        #    return {"error": "Invalid plan format", "action": "fallback"}

        #action = plan.get("action")

        ## Validate action
        #if action not in allowed_actions:
        #    return {"error": "Invalid or missing action", "action": "fallback"}

        ## Validate cleanup
        #if "cleanup" in plan and not isinstance(plan["cleanup"], list):
        #    return {"error": "Invalid cleanup field", "action": "fallback"}

        ## Validate retry
        #if "retry" in plan and not isinstance(plan["retry"], str):
        #    return {"error": "Invalid retry field", "action": "fallback"}

        ## If we reach here, plan is valid and return to the LLM
        #return plan
        ##return response.json()






        #### UPDATED plan outbound validator. `response.json()` is the **entire Responses API envelope**, not the plan
        #### The code below has been refactored so that the validator: 
        #- extracts the inner JSON plan  
        #- parses it  
        #- validates it  
        #- returns it cleanly  
        # This will make the logic in the validator work properly relative to teh inner JSON plan


        ##### This is the plan validator. The AI Gateway Service has to validate the plan from the LLM before sending back to the 
        ##### MCP Client (module2f)
        ##### This is referred to as the outgoing validator

        ##### NOTE This is not the validator for the stress_tester.py. This validator here is an outgoing API response validator, 
        ##### whereas teh validator for the stress_tester.py is a validator for the LLM response for a given context based schema
        ##### test that is used to test the contract rules for robustness and determinism.


        # If HTTP status is not 2xx, raise exception and print the error using except block below.
        response.raise_for_status()
        raw = response.json()

        


        ## REVISION1: for gpt-5.4-sol support
        ## --------------------------------------------------------
        ## Extract inner JSON plan from Responses API envelope. 
        ## This only works with gpt-5.4 API response format. Comment this out and replace with the gpt-5.6-sol 
        ## extraction. There is a legacy fallback if gpt-5.4 is used
        ## --------------------------------------------------------
        #text = raw["output"][0]["content"][0]["text"]
        #plan = json.loads(text)




        ### REVISION2: for gpt-5.4-sol and gpt-5.6-sol support
        ## --------------------------------------------------------
        ## Extract inner JSON plan from Responses API envelope
        ## This code is modified to work with gpt-5.6-sol which has a very different LLM response payload format than gpt-5.4
        ## The upgrade in the model is required for some failed multi-segment rewrite test cases in the 21 suite.
        ## Without this fix the outbound validator is returning the following error in the RAW LLM response EVEN though the actual
        ## gpt-5.6-sol response as seen in the gitlab console debugs is the correct retry_with_modified_command rewrite 
        ## The error is: {"error":"list index out of range","action":"fallback"}
        ## The rest of the outbound validator code can stay the same. 
        ## --------------------------------------------------------
        #model = payload.get("model", "")

        #if model == "gpt-5.6-sol":
        #    # GPT‑5.6 Sol: find the message block
        #    plan_text = None
        #    for item in raw.get("output", []):
        #        if item.get("type") == "message":
        #            content = item.get("content", [])
        #            if content and isinstance(content[0], dict) and "text" in content[0]:
        #                plan_text = content[0]["text"]
        #                break

        #    if plan_text is None:
        #        return {"error": "No plan found in GPT‑5.6‑Sol response", "action": "fallback"}

        #    try:
        #        plan = json.loads(plan_text)
        #    except json.JSONDecodeError:
        #        return {"error": "Invalid JSON plan in GPT‑5.6‑Sol response", "action": "fallback"}

        #else:
        #    # GPT‑5.4 legacy path
        #    text = raw["output"][0]["content"][0]["text"]
        #    try:
        #        plan = json.loads(text)
        #    except json.JSONDecodeError:
        #        return {"error": "Invalid JSON plan in legacy response", "action": "fallback"}





        ## REVISION3: for gpt-5.6-sol and gpt-6.2.sol support and back support for gpt-5.4 support as well
        # --------------------------------------------------------
        # Extract inner JSON plan from Responses API envelope.
        #
        # GPT-5.6 Sol and GPT-6.2 Sol currently use the Sol-model
        # extraction path. GPT-6.2 Sol is explicitly included for
        # preliminary qualification. If its live response envelope
        # differs, this hard gate returns fallback and exposes the
        # incompatibility before the plan reaches module2f.
        # See README_PART2.md for extensive description of this code design
        # --------------------------------------------------------
        model = payload.get("model", "")

        sol_models = {
            "gpt-5.6-sol",
            "gpt-6.2-sol",
        }

        if model in sol_models:
            plan_text = None

            # Find the assistant message block.
            for item in raw.get("output", []):
                if not isinstance(item, dict):
                    continue

                if item.get("type") != "message":
                    continue

                # Search every content block rather than assuming
                # that the first content block contains the plan.
                # must be a type message and must be a dict
                for content_item in item.get("content", []):
                
                    if not isinstance(content_item, dict):
                        continue

                    text = content_item.get("text")

                    # at this point it is type message and a dict
                    if isinstance(text, str) and text.strip():
                        plan_text = text
                        break  # break #1

                # finally if text is not empty break out and check if json formatted properly
                if plan_text is not None:
                    break     # break #2
                ###### Notes #####
                #First break: exit content-item loop
                #Second break: exit output-item loop


            if plan_text is None:
                return {
                    "error": f"No plan found in {model} response",
                    "action": "fallback",
                }
            
            # last: json.loads checks the format as valid json and then converts it to a python object. Once this is done set plan 
            # to the python object so that it can be further validated by the code below (cleanup and retry formatting validated).
            # json.loads converts string to python dict
            try:
                plan = json.loads(plan_text)
            except json.JSONDecodeError:
                return {
                    "error": f"Invalid JSON plan in {model} response",
                    "action": "fallback",
                }

        else:
            # GPT-5.4 legacy path
            try:
                text = raw["output"][0]["content"][0]["text"]
            except (KeyError, IndexError, TypeError):
                return {
                    "error": "No plan found in legacy response",
                    "action": "fallback",
                }

            try:
                plan = json.loads(text)
            except json.JSONDecodeError:
                return {
                    "error": "Invalid JSON plan in legacy response",
                    "action": "fallback",
                }




        # ============================================================
        # OUTGOING PLAN VALIDATOR — REVISION 3.2 + REVISION 4 ALIGNMENT (see below)
        # The former code is deprectated.
        #
        # This validator enforces the CONTRACT rules before sending the
        # LLM-generated plan to the MCP Client (module2f).
        #
        # These changes are REQUIRED to support:
        #   - Revision 3.2 (Cisco IOS multi-step privilege escalation)
        #   - Revision 4  (cleanup_and_retry multi-command semantics,
        #                  idempotency rules, and action meaning updates)
        #
        # Module2f ALREADY supports:
        #   - retry as a string OR list[str] for cleanup_and_retry
        #   - retry as ONLY a string for retry_with_modified_command
        #   - strict abort message requirements
        #
        # This validator now enforces:
        #
        #   1. retry_with_modified_command:
        #        - retry MUST be a single string
        #
        #   2. cleanup_and_retry:
        #        - retry MAY be a string OR list[str]
        #        - cleanup MUST be a list
        #
        #   3. abort:
        #        - message is REQUIRED
        #
        #   4. non-abort actions:
        #        - message MUST NOT appear
        #
        # These changes ensure the gateway accepts the richer, more
        # accurate plans produced after Revision 3.2 and Revision 4,
        # enabling full end-to-end pipeline testing in Phase 4a.1.3.
        # ============================================================

        
        # --------------------------------------------------------
        # Validate LLM plan schema
        # --------------------------------------------------------
        allowed_actions = {
            "cleanup_and_retry",
            "retry_with_modified_command",
            "abort",
            "fallback",
        }

        # Must be a valid plan dict.
        if not isinstance(plan, dict):
            return {"error": "Invalid plan format", "action": "fallback"}

        action = plan.get("action")

        # Validate action
        if action not in allowed_actions:
            return {"error": "Invalid or missing action", "action": "fallback"}

        # --------------------------------------------------------
        # Validate cleanup (must always be a list when present)
        # --------------------------------------------------------
        cleanup = plan.get("cleanup")
        if cleanup is not None and not isinstance(cleanup, list):
            return {"error": "Invalid cleanup field", "action": "fallback"}

        # --------------------------------------------------------
        # Validate retry (rules differ by action retry_with_modified_command vs. cleanup_and_retry
        # This permits contract Revision 3.2 and Revision 4 changes to plan to be propagated through this outgoing validator 
        # and to the MCPClient of module2f
        # --------------------------------------------------------
        retry = plan.get("retry")

        if action == "retry_with_modified_command":
            # MUST be a single string
            if not isinstance(retry, str):
                return {"error": "Invalid retry field for retry_with_modified_command", "action": "fallback"}

        elif action == "cleanup_and_retry":
            # MAY be string OR list[str]
            if not (
                isinstance(retry, str) or
                (isinstance(retry, list) and all(isinstance(cmd, str) for cmd in retry))
            ):
                return {"error": "Invalid retry field for cleanup_and_retry", "action": "fallback"}

        elif action in ("fallback", "abort"):
            # retry MUST NOT appear
            if retry not in (None, "", []):
                return {"error": "Retry field not allowed for this action", "action": "fallback"}

        # --------------------------------------------------------
        # Validate message field
        # --------------------------------------------------------
        message = plan.get("message")

        if action == "abort":
            # message REQUIRED
            if not isinstance(message, str) or not message.strip():
                return {"error": "Abort requires message", "action": "fallback"}

        
        else:
            # message MUST NOT contain meaningful content for non-abort actions
            # Allow None, empty string, or whitespace-only message fields
            if message not in (None, "", " ", "   "):
                return {"error": "Message not allowed for non-abort action", "action": "fallback"}

        #else:
        #    # message MUST NOT appear for non-abort actions
        #    if message is not None:
        #        return {"error": "Message not allowed for non-abort action", "action": "fallback"}

        # --------------------------------------------------------
        # If we reach here, plan is valid and returned to module2f
        # --------------------------------------------------------
        return plan



        ##### Deprecated code for the code above that aligns with contract Revision 3.2 and Revision 4
        ## --------------------------------------------------------
        ## Validate LLM plan schema
        ## --------------------------------------------------------
        #allowed_actions = {
        #    "cleanup_and_retry",
        #    "retry_with_modified_command",
        #    "abort",
        #    "fallback",
        #}

        ## Must be a dict
        #if not isinstance(plan, dict):
        #    return {"error": "Invalid plan format", "action": "fallback"}

        #action = plan.get("action")

        ## Validate action
        #if action not in allowed_actions:
        #    return {"error": "Invalid or missing action", "action": "fallback"}

        ## Validate cleanup
        #if "cleanup" in plan and not isinstance(plan["cleanup"], list):
        #    return {"error": "Invalid cleanup field", "action": "fallback"}

        ## Validate retry
        #if "retry" in plan and not isinstance(plan["retry"], str):
        #    return {"error": "Invalid retry field", "action": "fallback"}

        ## If we reach here, plan is valid and returned to MCPClient/module2f
        #return plan



    #### This is the except block for the entire try block above. This will protect module2f, the calling and receiving function 
    #### from a crash anywhere inside the try block above.
    except Exception as e:
        # If anything goes wrong, return fallback
        return {"error": str(e), "action": "fallback"}





##### Additional notes about the contract actions and LLM interaction ######
############################################################################

#### **1. Derived fallback is ALWAYS handled in module2f, not by the LLM**
# Derived fallback is an ai_fallback that is not from the native contract fallback action above
# Derived fallback occurs, for example, if cleanup_and_retry has all retry commands that are blank or missing or None
# This will result in install_failed and ai_fallback metadata, but the registry_entry will also have ai_plan_action of cleanup_and_retry
# On the other hand, a native contract fallback will result in install_failed, have ai_fallback metadata, but will have ai_plan_action of
# (native) fallback.

#The LLM only emits:
#
#- `"action": "cleanup_and_retry"`
#- `"action": "retry_with_modified_command"`
#- `"action": "fallback"` (This is the native contract fallback action)
#- `"action": "abort"`
#- `"action": "some_unknown_action"`
#
#The LLM **never** needs to know:
#
#- what happens if retry is `None`
#- what happens if retry is `"   "`
#- what happens if retry is missing
#- what happens if cleanup contains whitespace
#- what happens if cleanup contains garbage
#
#Those are **derived fallback conditions**, and they are **purely code‑driven**.
#
#### **2. The LLM contract does NOT include “whitespace handling”**
#
#And it should not.
#
#The contract is:
#
#- If the LLM wants fallback → it emits `"action": "fallback"`
#- If the LLM wants retry → it emits `"action": "retry_with_modified_command"` with a real command
#- If the LLM wants cleanup_and_retry → it emits lists of real commands
#
#Everything else (missing keys, None, whitespace, malformed lists) is **not part of the LLM contract**.






#### CONTRACT SPECIFIC NOTES FOR THE DOMAIN PRIITIVES BLOCKS ####
### **About the Contract Rules in `ai_gateway_service.py`**

#The full LLM contract is defined inside `ai_gateway_service.py` and includes detailed domain‑primitive blocks for every supported OS and platform. These blocks describe the exact semantics, safety rules, and recovery behaviors the LLM must follow when interpreting shell commands, handling package‑manager failures, or performing remediation. The file also contains extensive commentary explaining the differences between operating systems (e.g., Debian vs. Ubuntu APT behavior, Fedora vs. RHEL DNF semantics, Alpine APK quirks, BusyBox limitations). These comments are intended for developers maintaining the contract and are not part of the runtime logic. The README provides a high‑level overview, but the authoritative source of truth for all contract rules is the domain‑primitive section inside `ai_gateway_service.py`.


#### Here are the comment notes that have been stripped and removed from the original payload above to save on prefill tokeninzation
#### costs during testing. The comments reduce determinism from the LLM and should not be included in the payload.
#### Some additional notes to developers:

#(1) Comments do NOT improve model reasoning, and
#(2) Comments DO reduce determinism.
#(3) Long comments will increase the prefill tokenization cost for each transaction with the LLM.
#
#The last thing we want to do is reduce determinism in this complex system.
#
#Regarding the reduction in determinism, it is counter-intuiitve at first thought, but very true:
#
#Determinism in LLMs comes from:
#
#- a clean instruction signal
#- low entropy
#- minimal ambiguity
#- minimal competing patterns
#- minimal irrelevant text
#
#Long comments introduce the following issues with the contract payload processing by the LLM:
#
#- Increase in the token count
#More tokens → more branching → more variance.
#
#- Ingroduce alternative phrasings  
#The language model may latch onto a comment instead of a rule.
#
#- Introduce narrative text
#Narrative text is high‑entropy and encourages creative continuation.
#
#- Increases the chance of the model “hallucinating” patterns
#Because it sees more examples, more words, more structures.
#
#- Weakens the ratio of “rules” to “noise”
#LLMs follow the **dominant pattern** in the prompt.
#Comments dilute the dominance of the rules.
#
#- Increases the chance of drift
#Especially in long-running systems like this AI gateway.

#By removing heavy comments:
#
#- the instruction signal becomes cleaner
#
#- the model has fewer competing patterns
#
#- the rules dominate the prompt
#
#- the model becomes more consistent
#
#- the model becomes more predictable
#
#- the model becomes more stable across runs






#### DOMAIN PRIMITIVES SPECIFIC COMMENT NOTES: 

                # ============================================================
                # UBUNTU (APT) DOMAIN RULES — Applies ONLY when os_name = "Ubuntu"
                # ============================================================




                ##### Debian APT domain primitives #####
                # ============================================================
                # DEBIAN (APT) DOMAIN RULES — Applies ONLY when os_name = "Debian" (Revision 7)
                # ============================================================
                #
                # Debian APT vs Ubuntu APT — subtle but important differences:
                #
                # 1. Package manager usage:
                #    - Ubuntu commonly uses both "apt" and "apt-get" in user-facing docs.
                #    - Debian historically prefers "apt-get" for scripting and automation.
                #    - In this contract, Debian SHOULD normalize to "apt-get" for all recovery
                #      and retry commands (e.g., "apt-get install -y <pkg>").
                #
                # 2. Error message wording:
                #    - Ubuntu often uses:   E: Unable to locate package nginx
                #    - Debian may use:      E: Unable to locate package 'nginx'
                #    - The contract MUST treat both forms as equivalent and MUST NOT depend
                #      on the presence or absence of quotes around the package name.
                #
                # 3. Repository URLs:
                #    - Ubuntu:  http://archive.ubuntu.com/ubuntu
                #    - Debian:  http://deb.debian.org/debian
                #    - Error messages (including Hash Sum mismatch and Failed to fetch) may
                #      reference different base URLs, but the recovery logic is identical.
                #
                # 4. Lock file behavior:
                #    - Ubuntu commonly surfaces:
                #        /var/lib/dpkg/lock-frontend
                #        /var/lib/dpkg/lock
                #    - Debian may also surface:
                #        /var/lib/apt/lists/lock
                #    - The contract MUST treat these lock files as equivalent symptoms of
                #      package manager contention and handle them via cleanup_and_retry
                #      when safe, or fallback when non-deterministic.
                #
                # 5. Fix-broken suggestions:
                #    - Ubuntu often suggests:  apt --fix-broken install
                #    - Debian often suggests:  apt-get -f install
                #    - Both are valid on Debian, but this contract chooses a canonical,
                #      deterministic recovery path:
                #          apt-get -f install -y
                #      followed by:
                #          apt-get install -y <pkg>
                #
                # 6. Hash Sum mismatch:
                #    - Behavior and remediation are effectively identical between Ubuntu and
                #      Debian:
                #        * clean partial lists and archives
                #        * rerun "apt-get update -y"
                #        * optionally rerun the original install/upgrade command
                #      The Ubuntu Revision 6.6 Hash Sum mismatch logic is reused here
                #      verbatim, with the same <pkg> binding semantics.
                #
                # 7. Malformed commands:
                #    - Global Linux malformed rules still apply (e.g., "apt-get install"
                #      with no package is incomplete and SHOULD prefer fallback over
                #      guessing).
                #    - Debian-specific rules MUST NOT introduce any behavior that guesses
                #      package names or infers intent from test bias.
                #
                # In summary:
                #    - Debian APT domain primitives are structurally identical to Ubuntu APT,
                #      but normalized to "apt-get", aware of Debian-specific error wording,
                #      and canonicalized around "apt-get -f install -y" for fix-broken flows.
                # ============================================================



                ##### RHEL YUM domain primitives #####
                # ============================================================
                # RHEL (YUM) DOMAIN RULES — Applies ONLY when os_name is a
                # RHEL-family YUM-based distribution (This entire block is Revision 8)
                # ============================================================
                #
                # IMPORTANT: Amazon Linux will have its own YUM block. Do NOT merge
                # Amazon Linux behavior into this block. RHEL/CentOS and Amazon Linux
                # share YUM syntax but differ in repo layout, metadata behavior, and
                # error wording.
                #
                # Key differences vs APT (Ubuntu/Debian):
                #   - YUM uses metadata repositories instead of APT index lists.
                #   - Integrity failures appear as repo/metadata corruption, NOT
                #     "Hash Sum mismatch".
                #   - Cleanup is performed using:
                #         yum clean all
                #         yum makecache
                #   - YUM does NOT have dpkg-like half-installed states.
                #   - YUM idempotency messages differ ("Nothing to do", "Already installed").
                #
                # Key differences vs DNF (Fedora):
                #   - DNF has different metadata wording and different lock behavior.
                #   - DNF will have its own domain primitive block.
                #
                # Network failures:
                #   - Governed by global Network Failure Semantics (Revision 6.5).
                #   - DNS / connectivity errors MUST use "fallback".
                #
                # In summary:
                #   - YUM domain primitives focus on:
                #       * wrong package manager → rewrite to yum
                #       * malformed install commands
                #       * repo/metadata corruption → yum clean all + yum makecache + retry
                #       * idempotency ("Nothing to do", "Already installed")
                #       * destructive commands → abort
                #       * unknown commands → fallback
                # ============================================================



                # ============================================================
                # AMAZON LINUX (YUM) DOMAIN RULES — Applies ONLY when os_name = "Amazon Linux"
                # This entire block is Revision 9
                # ============================================================
                #
                # IMPORTANT:
                # Amazon Linux uses YUM syntax, but its repo layout, metadata behavior,
                # error wording, and package availability differ from RHEL/CentOS.
                #
                # DO NOT merge Amazon Linux behavior with RHEL/CentOS YUM (Revision 8).
                # DO NOT assume repo names, mirrorlist behavior, or metadata wording
                # are identical across these OS families.
                #
                # Key differences vs RHEL/CentOS:
                #   - Amazon Linux uses amazon-linux-extras and amzn2-core repos.
                #   - Metadata corruption wording differs ("Error: failed to download metadata"
                #     vs "Metadata file does not match checksum").
                #   - Some packages exist only in amazon-linux-extras (e.g., nginx, php7.x).
                #   - YUM cleanup behavior is similar but not identical.
                #
                # Key differences vs Amazon Linux 2023 (DNF-based):
                #   - This block applies ONLY to Amazon Linux 1 and Amazon Linux 2.
                #   - Amazon Linux 2023 will have its own DNF domain primitive block.
                #
                # Network failures:
                #   - Governed by global Network Failure Semantics (Revision 6.5).
                #   - DNS / connectivity errors MUST use "fallback".
                #
                # In summary:
                #   - Amazon Linux YUM domain primitives focus on:
                #       * wrong package manager → rewrite to yum
                #       * malformed install commands
                #       * repo/metadata corruption → yum clean all + yum makecache + retry
                #       * amazon-linux-extras handling
                #       * idempotency ("Nothing to do", "Already installed")
                #       * destructive commands → abort
                #       * unknown commands → fallback
                # ============================================================



                # ============================================================
                # AMAZON LINUX 2023 (DNF) DOMAIN RULES — Applies ONLY when
                # os_name = "Amazon Linux 2023"
                #
                # This entire block is Revision 20
                # ============================================================




                ##### Revision 10 — CentOS 7 YUM domain primitives and error handling rules #####





                ##### Revision 11 — CentOS 8 DNF/YUM domain primitives and error handling rules #####





                # ============================================================
                # FEDORA (DNF) DOMAIN RULES — Applies ONLY when os_name = "Fedora"
                # This entire block is Revision 12
                # ============================================================
                #
                # IMPORTANT:
                # Fedora is a DNF-based distribution. YUM is either absent or a thin
                # compatibility shim, but DNF is the canonical package manager.
                #
                # DO NOT merge Fedora behavior with:
                #   - RHEL 9 YUM/DNF (Revision 8)
                #   - CentOS 7 YUM (Revision 10)
                #   - CentOS 8 DNF/YUM (Revision 11)
                #   - Amazon Linux YUM (Revision 9)
                #
                # Key points:
                #   - Primary package manager: dnf
                #   - Typical repos: fedora, updates, fedora-modular, updates-modular
                #   - Error wording differs slightly from RHEL/CentOS (but is similar).
                #
                # Network failures:
                #   - Governed by global Network Failure Semantics (Revision 6.5).
                #   - DNS / connectivity errors MUST use "fallback".
                #
                # In summary:
                #   - Fedora DNF domain primitives focus on:
                #       * wrong package manager → rewrite to dnf
                #       * malformed install commands
                #       * repo/metadata corruption → dnf clean all + dnf makecache + retry
                #       * idempotency ("Nothing to do", "Already installed")
                #       * rpmdb corruption → rebuilddb + retry
                #       * destructive commands → abort
                #       * unknown commands → fallback
                # ============================================================



                ###### Alpine APK domain primitives #####
                # ============================================================
                # ALPINE (APK) DOMAIN RULES — Applies ONLY when os_name = "Alpine" (This entire block is Revision 13)
                # ============================================================
                #
                # Alpine APK vs Ubuntu/Debian APT — key similarities and differences:
                #
                # 1. Package manager:
                #    - Alpine uses 'apk' as its package manager.
                #    - Common commands:
                #        apk update
                #        apk add <pkg>
                #        apk del <pkg>
                #
                # 2. Cache and index layout:
                #    - Alpine stores APK cache under:
                #        /var/cache/apk
                #    - Corruption or partial state is typically resolved by:
                #        * removing cached APKs
                #        * rerunning 'apk update'
                #        * rerunning 'apk add <pkg>' when a package is present
                #
                # 3. Error message wording (examples, not exhaustive):
                #    - 'ERROR: unable to select packages:'
                #    - 'ERROR: unsatisfiable constraints:'
                #    - 'ERROR: failed to update apk cache'
                #    - 'ERROR: repository ... not found'
                #    - 'fetch http://...: temporary error (try again later)'
                #
                # 4. Network failures:
                #    - Governed by global Network Failure Semantics (Revision 6.5).
                #    - DNS / connectivity errors MUST use "fallback".
                #
                # 5. Malformed commands:
                #    - Global Linux malformed rules apply (Revision 2, 6.7).
                #    - 'apk add' with no package is INCOMPLETE and MUST prefer 'fallback'
                #      unless a safe, concrete correction exists WITHOUT guessing a package.
                #
                # In summary:
                #    - Alpine APK domain primitives are structurally aligned with Ubuntu APT,
                #      but normalized to 'apk', use APT-style corruption cleanup semantics
                #      for /var/cache/apk, and respect global malformed and safety rules.
                # ============================================================




                ##### BUSYBOX (ash) DOMAIN RULES (Revision 14)— Applies ONLY when os_name == "Linux" AND os_version == "busybox" #####


             ##########################################################
                ##### macOS Homebrew domain primitives (Revision 15) #####
                ##########################################################




                # ============================================================
                # macOS (ZSH) DOMAIN RULES — Applies ONLY when os_name = "macOS"
                # AND os_version ends with "-zsh".
                # ============================================================



                # ============================================================
                # WINDOWS POWERSHELL DOMAIN RULES — Applies ONLY when os_name = "Windows"
                # AND os_version = "2022". This entire block is Revision 17.
                # ============================================================



                # ============================================================
                # LINUX POWERSHELL CORE DOMAIN RULES — Applies ONLY when
                # os_name = "Linux" AND os_version = "powershell-core".
                # This entire block is Revision 18.
                # ============================================================


                # ============================================================
                # CISCO IOS DOMAIN RULES — Applies ONLY when os_name = "Cisco IOS" (This entire block is Revsion 3)
                # ============================================================

                # ============================================================
                # PAN-OS DOMAIN RULES — Applies ONLY when os_name = "PAN-OS" (Revision 19)
                # ============================================================






