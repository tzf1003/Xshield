"""Optional CPU training helpers for precomputed synthetic order features.

The encoder supplies a fixed real-valued feature vector for each form. Only
the five action scores are exported. Subtypes are auxiliary training targets,
never features or evidence of entitlement. See docs/04 for the input contract.
"""
from dataclasses import dataclass

import torch
from torch import nn
from torch.nn import functional as F


ACTIONS = ("edit", "approve", "delete", "export", "unknown")
SUBTYPES = ("send", "read", "stop", "part", "file", "other")
UNKNOWN = ACTIONS.index("unknown")
IGNORE = -100
ACTION_MIN = 0.94


class ActionHead(nn.Module):
    def __init__(self, width):
        super().__init__()
        self.shared = nn.Sequential(
            nn.Dropout(0.105), nn.Linear(width, 112), nn.SiLU(),
            nn.Dropout(0.16), nn.Linear(112, 48), nn.SiLU(),
        )
        self.action = nn.Linear(48, len(ACTIONS))
        self.subtype = nn.Linear(48, len(SUBTYPES))

    def forward(self, features):
        return self.action(self.shared(features))

    def loss(self, features, actions, subtypes, weights, auxiliary):
        representation = self.shared(features)
        main = F.cross_entropy(self.action(representation), actions, reduction="none")
        # Per-row reduction makes a batch with no subtype labels well defined.
        extra = F.cross_entropy(self.subtype(representation), subtypes,
                                ignore_index=IGNORE, reduction="none")
        return ((main + auxiliary * extra) * weights).sum() / weights.sum()


def validate(features, actions, subtypes, weights):
    """Check a numeric training split before shuffling or parameter updates."""
    if features.ndim != 2 or not features.shape[0] or not features.shape[1]:
        raise ValueError("expected a nonempty matrix")
    if features.dtype != torch.float32 or not torch.isfinite(features).all():
        raise ValueError("invalid features")
    if any(t.shape != (len(features),) for t in (actions, subtypes, weights)):
        raise ValueError("unaligned rows")
    if actions.dtype != torch.long or subtypes.dtype != torch.long:
        raise ValueError("labels must be integers")
    if not ((0 <= actions) & (actions < len(ACTIONS))).all():
        raise ValueError("invalid action")
    outside = (actions == UNKNOWN) & (subtypes >= 0) & (subtypes < len(SUBTYPES))
    if not ((subtypes == IGNORE) | outside).all():
        raise ValueError("invalid subtype for action")
    if weights.dtype != torch.float32 or not (torch.isfinite(weights) & (weights > 0)).all():
        raise ValueError("invalid sample weights")


def checkpoints(features, actions, subtypes, weights, *, seed, auxiliary,
                epochs=20, batch_size=640):
    """Yield a live eval-mode network after each epoch. Clone selected weights."""
    validate(features, actions, subtypes, weights)
    if epochs < 1 or batch_size < 1 or not 0 <= auxiliary <= 1:
        raise ValueError("invalid training parameters")
    torch.manual_seed(seed)
    net = ActionHead(features.shape[1])
    optimizer = torch.optim.AdamW(net.parameters(), lr=0.003, weight_decay=0.024)
    schedule = torch.optim.lr_scheduler.CosineAnnealingLR(
        optimizer, T_max=epochs, eta_min=0.00015)
    for epoch in range(1, epochs + 1):
        net.train()
        for rows in torch.randperm(len(features)).split(batch_size):
            optimizer.zero_grad(set_to_none=True)
            loss = net.loss(features[rows], actions[rows], subtypes[rows], weights[rows], auxiliary)
            if not torch.isfinite(loss):
                raise ValueError("non-finite training loss")
            loss.backward()
            optimizer.step()
        schedule.step()
        yield epoch, net.eval()


def supported(facts):
    """Return one flag per form from [..., targets, 15] bound facts.

    Only a complete set of sourced, enabled, internally consistent targets
    can support a change to a concrete label. Empty target lists cannot.
    """
    row = ((facts[..., 0] == 1) & (facts[..., 7] == 1) & (facts[..., 12] == 1)
           & (facts[..., 13] == 0) & (facts[..., 14] == 0))
    origins = facts[..., :7]
    pages = facts[..., 7:12]
    unique = (origins.sum(-1) == 1) & (pages.sum(-1) == 1)
    binary = ((facts == 0) | (facts == 1)).all(-1)
    valid = row & unique & binary
    return valid.any(-1, keepdim=True) & valid.all(-1, keepdim=True)


@dataclass(frozen=True)
class Thresholds:
    abstain: float
    recover: float
    replace: float

    def __post_init__(self):
        # An upper bound greater than one disables that branch.
        if not (0 <= self.abstain <= 1 and ACTION_MIN <= self.recover <= 1.1
                and ACTION_MIN <= self.replace <= 1.1):
            raise ValueError("invalid action thresholds")


def predict(scores):
    confidence, action = scores.softmax(-1).max(-1)
    # The consumer converts the float32 score to a Python float before comparing.
    # Rounding the threshold itself to float32 would accept 0.9399999976.
    return torch.where(confidence.double() >= ACTION_MIN, action, UNKNOWN)


def combine(scores, prior, facts, thresholds):
    """Use the same action selection in development and inference.

    Facts may restrict a revision but can never confer permission. The
    separate per-target policy, references and content checks still apply.
    """
    confidence, action = scores.softmax(-1).max(-1)
    previous = predict(prior)
    defer = (action == UNKNOWN) & (confidence >= thresholds.abstain)
    # Boolean operators are also supported by the CPU ONNX execution provider.
    recover = (previous == UNKNOWN) & (confidence.double() >= thresholds.recover)
    replace = (previous != UNKNOWN) & (previous != action) & (confidence >= thresholds.replace)
    change = recover | replace
    revise = (action != UNKNOWN) & supported(facts).squeeze(-1) & change
    return torch.where((defer | revise).unsqueeze(-1), scores, prior)
