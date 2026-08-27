"""An automagic module to use configuration data to configure and then
construct classes that fulfill the descendants of a :class:`~volatility3.framewo
rk.interfaces.configuration.ConfigurableInterface`."""

import logging
import sys
from typing import List

from volatility3 import framework
from volatility3.framework import constants
from volatility3.framework import interfaces

vollog = logging.getLogger(__name__)


class ConstructionMagic(interfaces.automagic.AutomagicInterface):
    """Constructs underlying layers.

    Class to run through the requirement tree of the :class:`~volatility3.framework.interfaces.configuration.ConfigurableInterface`
    and from the bottom of the tree upwards, attempt to construct all
    :class:`~volatility3.framework.interfaces.configuration.ConstructableRequirementInterface` based classes.

    :warning: This `automagic` should run first to allow existing configurations to have been constructed for use by later automagic
    """

    priority = 0

    def __call__(
        self,
        context: interfaces.context.ContextInterface,
        config_path: str,
        requirement: interfaces.configuration.RequirementInterface,
        progress_callback=None,
        optional=False,
    ) -> List[str]:
        framework.import_files(sys.modules["volatility3.framework.layers"])

        result: List[str] = []
        if requirement.unsatisfied(context, config_path):

            subreq_config_path = interfaces.configuration.path_join(
                config_path, requirement.name
            )
            for subreq in requirement.requirements.values():
                try:
                    self(
                        context,
                        subreq_config_path,
                        subreq,
                        optional=optional or subreq.optional,
                    )
                except Exception as e:
                    vollog.log(
                        constants.LOGLEVEL_VVVV, f"Construction Exception occurred: {e}"
                    )
                invalid = subreq.unsatisfied(context, subreq_config_path)
                if invalid and not (optional or subreq.optional):
                    vollog.log(
                        constants.LOGLEVEL_V,
                        f"Failed on requirement: {subreq_config_path}",
                    )
                    result.append(
                        interfaces.configuration.path_join(
                            subreq_config_path, subreq.name
                        )
                    )
            if result:
                return result
            elif isinstance(
                requirement, interfaces.configuration.ConstructableRequirementInterface
            ):
                requirement.construct(context, config_path)

        if progress_callback is not None:
            progress_callback(100, "Reconstruction finished")

        return []
