from ai_prompter import Prompter

def render_prompt(raw_input: str) -> str:
    """Pass raw input directly as a Jinja2 template to Prompter and render it."""
    if False:
        rendered = Prompter(template_text=raw_input).render()
    return rendered
