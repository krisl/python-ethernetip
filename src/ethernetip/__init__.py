"""fast, simple packet creation and parsing."""

__author__ = 'Sebastian Block'
__author_email__ = 'sebastian.block@world-wi.de'
__license__ = 'MIT'
__url__ = 'https://codeberg.org/paperwork/python-ethernetip'
__version__ = '1.1.2'

from .ethernetip import *
from .cip_objects import CIPObject, IdentityObject
from .cip_path import parseReqPath, parseConnectionPath
from .adapter import (
    EtherNetIPAdapter,
    AdapterAssembly,
    AdapterConnection,
    IO_TYPE_PRODUCE,
    IO_TYPE_CONSUME,
)
