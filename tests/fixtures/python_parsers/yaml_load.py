import yaml
import yaml as y
from yaml import CLoader, UnsafeLoader, load_all, unsafe_load
from yaml.cyaml import CUnsafeLoader as CU


def reports(stream):
    yaml.unsafe_load(stream)
    unsafe_load(stream)
    y.unsafe_load_all(stream)
    list(yaml.load_all(stream, Loader=yaml.UnsafeLoader))
    list(y.load_all(stream, y.Loader))
    list(load_all(stream, Loader=UnsafeLoader))
    list(yaml.load_all(stream, CLoader))
    list(yaml.load_all(stream, Loader=yaml.CUnsafeLoader))
    list(yaml.load_all(Loader=yaml.loader.Loader, stream=stream))
    list(yaml.load_all(stream, CU))


def clean(stream, loader):
    list(yaml.safe_load_all(stream))
    list(yaml.load_all(stream, Loader=yaml.SafeLoader))
    list(yaml.load_all(stream, yaml.CSafeLoader))
    list(yaml.load_all(stream, Loader=yaml.FullLoader))
    list(yaml.load_all(stream, Loader=loader))
    yaml.full_load_all(stream)
    yaml.load(stream, Loader=yaml.UnsafeLoader)
