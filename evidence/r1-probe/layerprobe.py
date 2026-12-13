"""R-1 probe: print the layer chain Volatility builds for -f IMAGE, with no symbols."""
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements


class LayerProbe(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [requirements.TranslationLayerRequirement(name="primary", optional=False)]

    def _rows(self):
        name = self.config.get("primary")
        if name is None:
            yield 0, ("<primary not satisfied>", "", "")
            return
        depth = 0
        while True:
            layer = self.context.layers[name]
            yield depth, (name, type(layer).__module__ + "." + type(layer).__name__, f"0x{layer.maximum_address:x}")
            deps = layer.dependencies
            if not deps:
                break
            name = deps[0]
            depth += 1

    def run(self):
        return renderers.TreeGrid([("Layer", str), ("LayerClass", str), ("MaxAddr", str)], self._rows())
