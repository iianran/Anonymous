from collections import deque


class Dataflow:

    def __init__(self, cfg, transfer, refine=None, max_steps=100000):
        self.cfg = cfg
        self.transfer = transfer
        self.refine = refine
        self.max_steps = max_steps

    def run(self, initial_state):
        cfg = self.cfg
        in_states = {}
        out_states = {}
        if cfg.entry is None or cfg.nodes.get(cfg.entry) is None:
            return in_states, out_states
        in_states[cfg.entry] = initial_state.copy()
        queue = deque([cfg.entry])
        queued = {cfg.entry}
        steps = 0
        while queue:
            u = queue.popleft()
            queued.discard(u)
            steps += 1
            if steps > self.max_steps:
                raise RuntimeError("dataflow did not converge")
            state_in = in_states[u]
            state_out = self.transfer(cfg.nodes[u], state_in.copy())
            out_states[u] = state_out
            for edge in cfg.out.get(u, ()):
                ns = state_out.copy()
                if edge.cond is not None and self.refine is not None:
                    cond_node, truth = edge.cond
                    self.refine(ns, cond_node, truth)
                v = edge.dst
                if v not in in_states:
                    in_states[v] = ns
                    if v not in queued:
                        queue.append(v)
                        queued.add(v)
                else:
                    merged = in_states[v].copy()
                    merged.join_with(ns)
                    if not merged.equals(in_states[v]):
                        in_states[v] = merged
                        if v not in queued:
                            queue.append(v)
                            queued.add(v)
        return in_states, out_states
