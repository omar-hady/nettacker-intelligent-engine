# nettacker-intelligent-engine
An intelligent scanning engine extension for OWASP Nettacker introducing decision-based execution, target prioritization, and dead host detection to improve reconnaissance efficiency.

## Architecture Diagram
                +----------------------+
                |   Target Input       |
                | (IPs, Domains, URLs) |
                +----------+-----------+
                           |
                           v
                +----------------------+
                |  Target Validator    |
                | (Alive / Dead Check) |
                +----------+-----------+
                           |
                           v
                +----------------------+
                |   Priority Queue     |
                | (Sort Targets)       |
                +----------+-----------+
                           |
                           v
                +----------------------+
                |  Decision Engine     |
                | (Select Modules)     |
                +----------+-----------+
                           |
                           v
                +----------------------+
                |  Module Executor     |
                | (HTTP, DNS, etc)     |
                +----------+-----------+
                           |
                           v
                +----------------------+
                |   Result Analyzer    |
                | (Extract Insights)   |
                +----------+-----------+
                           |
                           v
                +----------------------+
                | Adaptive Feedback    |
                | (Update Strategy)    |
                +----------------------+

## Decision Engine Logic
def decision_engine(target, scan_results):
    selected_modules = []

    if target.port == 80 or target.port == 443:
        selected_modules.append("http_scan")

    if "login" in scan_results.page_content:
        selected_modules.append("bruteforce_module")

    if scan_results.status_code == 403:
        selected_modules.append("bypass_module")

    if "api" in target.url:
        selected_modules.append("api_fuzzing")

    return selected_modules
    
## Priority Queue Design

import heapq

class Target:
    def __init__(self, url, priority):
        self.url = url
        self.priority = priority

    def __lt__(self, other):
        return self.priority < other.priority


priority_queue = []

def add_target(target):
    heapq.heappush(priority_queue, target)

def get_next_target():
    return heapq.heappop(priority_queue)
