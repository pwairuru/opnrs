use opnrs_core::Error;
use opnrs_plugins::{ManPageRef, ManPageSource, Plugin, PluginInfo, PluginRegistry};
use std::sync::Arc;

struct MetadataPlugin(PluginInfo);

impl Plugin for MetadataPlugin {
    fn info(&self) -> PluginInfo {
        self.0.clone()
    }
}

fn plugin_with_manpage(page: ManPageRef) -> MetadataPlugin {
    MetadataPlugin(PluginInfo::new("metadata", "Metadata", "1.0.0", "test plugin").manpage(page))
}

#[test]
fn builtin_plugins_declare_valid_manpages() {
    let reg = PluginRegistry::with_builtins();
    let descriptors = reg.descriptors();
    assert!(!descriptors.is_empty());

    for descriptor in &descriptors {
        assert!(
            !descriptor.manpages.is_empty(),
            "{} has no man pages",
            descriptor.id
        );
        for page in &descriptor.manpages {
            assert!(!page.name.is_empty(), "{} empty page name", descriptor.id);
            assert!(
                !page.name.chars().any(char::is_control),
                "{} control character in {:?}",
                descriptor.id,
                page.name
            );
            assert!(
                page.name.chars().count() <= 120,
                "{} name too long",
                descriptor.id
            );
            assert!(
                page.online_url().is_some(),
                "{} page {:?} has no online URL",
                descriptor.id,
                page
            );
            match page.source {
                ManPageSource::Internal => {
                    assert!(
                        (1..=9).contains(&page.section),
                        "{} invalid internal section on {:?}",
                        descriptor.id,
                        page
                    );
                    assert!(page.is_internal());
                    assert!(
                        page.url.is_none(),
                        "{} internal page has URL: {:?}",
                        descriptor.id,
                        page
                    );
                }
                ManPageSource::External => {
                    assert!(!page.is_internal());
                    assert!(
                        page.section <= 9,
                        "{} invalid external section on {:?}",
                        descriptor.id,
                        page
                    );
                    if page.section == 0 {
                        assert!(
                            page.url.is_some(),
                            "{} external link without URL: {:?}",
                            descriptor.id,
                            page
                        );
                    }
                    if let Some(url) = &page.url {
                        assert!(
                            url.starts_with("https://"),
                            "{} bad URL {url}",
                            descriptor.id
                        );
                    }
                    let label = page.label();
                    assert!(!label.is_empty(), "{} empty external label", descriptor.id);
                    assert!(
                        !label.chars().any(char::is_control),
                        "{} control character in external label",
                        descriptor.id
                    );
                }
            }
        }
    }

    let network = descriptors
        .iter()
        .find(|d| d.id == "network")
        .expect("network plugin present");
    let trunk = network
        .manpages
        .iter()
        .find(|p| p.name == "trunk" && p.section == 4)
        .expect("network declares trunk(4)");
    assert_eq!(trunk.source, ManPageSource::Internal);
    assert!(trunk.url.is_none());
    assert_eq!(trunk.label(), "trunk(4)");

    let squid = descriptors
        .iter()
        .find(|d| d.id == "squid")
        .expect("squid plugin present");
    let squid_page = squid.manpages.first().expect("squid man page");
    assert_eq!(squid_page.source, ManPageSource::External);
    let url = squid_page.url.as_deref().expect("squid URL");
    assert!(url.starts_with("https://"), "{url}");
    assert_eq!(squid_page.online_url().as_deref(), Some(url));
}

#[test]
fn manpage_constructors_label_and_online_url() {
    let internal = ManPageRef::internal("pf", 4);
    assert_eq!(internal.source, ManPageSource::Internal);
    assert!(internal.is_internal());
    assert_eq!(internal.label(), "pf(4)");
    assert_eq!(internal.url, None);
    assert_eq!(
        internal.online_url().as_deref(),
        Some("https://man.openbsd.org/pf.4")
    );

    let external = ManPageRef::external("squid", 8);
    assert_eq!(external.source, ManPageSource::External);
    assert!(!external.is_internal());
    assert_eq!(external.label(), "squid(8)");
    assert_eq!(external.url, None);
    assert_eq!(
        external.online_url().as_deref(),
        Some("https://man.openbsd.org/squid.8")
    );

    let linked = ManPageRef::external("squid", 8).with_url("https://www.squid-cache.org/Doc/man/");
    assert_eq!(linked.label(), "squid(8)");
    assert_eq!(
        linked.online_url().as_deref(),
        Some("https://www.squid-cache.org/Doc/man/")
    );

    let link = ManPageRef::external_link("Squid manual", "https://www.squid-cache.org/Doc/man/");
    assert_eq!(link.name, "Squid manual");
    assert_eq!(link.section, 0);
    assert_eq!(link.source, ManPageSource::External);
    assert_eq!(
        link.url.as_deref(),
        Some("https://www.squid-cache.org/Doc/man/")
    );
    assert_eq!(link.label(), "Squid manual");
    assert_eq!(
        link.online_url().as_deref(),
        Some("https://www.squid-cache.org/Doc/man/")
    );

    let no_url = ManPageRef::external("custom", 0);
    assert_eq!(no_url.label(), "custom");
    assert_eq!(no_url.online_url(), None);
}

#[test]
fn register_rejects_invalid_manpage_metadata() {
    let cases = [
        ManPageRef::internal("pf", 0),
        ManPageRef::internal("bad name", 4),
        ManPageRef::internal("pf", 4).with_url("https://example.test/pf"),
        ManPageRef::external("squid", 8).with_url("http://example.test/squid"),
        ManPageRef::external("squid", 0),
    ];

    for page in cases {
        let mut reg = PluginRegistry::new();
        let err = reg
            .register(Arc::new(plugin_with_manpage(page.clone())))
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidInput(_)),
            "{page:?} produced {err:?}"
        );
        assert_eq!(reg.len(), 0, "rejected plugin was inserted");
    }

    let mut reg = PluginRegistry::new();
    reg.register(Arc::new(plugin_with_manpage(ManPageRef::external_link(
        "manual",
        "https://example.test/manual",
    ))))
    .unwrap();
    assert_eq!(reg.len(), 1);
}
