"""Public evaluation API; intentionally has no execute method."""
from .kernel import evaluate
from .evidence import envelope

class TrustRuntime:
    def evaluate(self, ir, *, safety, harm, authority, model, uncertainty):
        decision = evaluate(ir,safety=safety,harm=harm,authority=authority,model=model,uncertainty=uncertainty)
        return envelope(ir,decision)
