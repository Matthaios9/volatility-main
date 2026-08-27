
from volatility3.framework.symbols import intermed
from volatility3.framework.symbols.linux.extensions import bash


class BashIntermedSymbols(intermed.IntermediateSymbolTable):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.set_type_class("hist_entry", bash.hist_entry)
