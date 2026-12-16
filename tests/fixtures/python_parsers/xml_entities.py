import lxml.etree
import lxml.etree as ET
import lxml.objectify
from lxml import etree, objectify
from lxml.etree import XMLParser, iterparse as ip
from xml.etree import ElementTree

RESOLVE = True


def reports(source):
    etree.XMLParser(resolve_entities=True)
    ET.XMLParser(load_dtd=True, resolve_entities=True)
    XMLParser(no_network=True, resolve_entities=True)
    etree.ETCompatXMLParser(resolve_entities=True)
    etree.XMLPullParser(events=("end",), resolve_entities=True)
    ip(source, resolve_entities=True)
    objectify.makeparser(resolve_entities=True)
    lxml.etree.XMLParser(resolve_entities=True)
    lxml.objectify.makeparser(remove_blank_text=False, resolve_entities=True)
    etree.XMLParser(
        huge_tree=False,
        resolve_entities=True,
    )
    etree.XMLParser(resolve_entities=RESOLVE)


def clean(source, flag):
    etree.XMLParser(resolve_entities=False)
    etree.XMLParser(resolve_entities="internal")
    etree.XMLParser(no_network=True)
    etree.XMLParser(resolve_entities=flag)
    etree.iterparse(source, events=("end",))
    objectify.makeparser(resolve_entities=False)
    ElementTree.XMLParser(resolve_entities=True)
