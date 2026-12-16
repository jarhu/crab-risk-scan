import yaml


def read_documents(stream):
    return list(yaml.load_all(stream, Loader=yaml.UnsafeLoader))
