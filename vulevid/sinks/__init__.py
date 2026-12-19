_INSTALLED = False


def ensure_installed():
    global _INSTALLED
    if _INSTALLED:
        return
    from sinks import memory_sink, numeric_sink, struct_sink
    memory_sink.install_vocab()
    numeric_sink.install()
    struct_sink.install()
    _INSTALLED = True
