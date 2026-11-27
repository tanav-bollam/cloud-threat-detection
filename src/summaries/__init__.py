"""Optional plain-language incident summaries written by a LOCAL language model (Ollama).

The model only describes incidents the detector already produced: it never changes detection, severity, risk or status.
Everything it is given is minimised and sanitised (facts.py), it can only be reached on this machine (client.py), what it
writes is checked against the incident's own data (check.py), and anything that fails falls back to a deterministic
template (template.py). Off by default; nothing here is needed to run the project.
"""
