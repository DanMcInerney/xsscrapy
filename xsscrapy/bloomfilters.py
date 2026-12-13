from scrapy.dupefilters import RFPDupeFilter


class BloomURLDupeFilter(RFPDupeFilter):
    """Compatibility alias for the removed pybloomfilter implementation."""
