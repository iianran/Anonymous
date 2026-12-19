LIBRARIES = (
    {
        "name": "glib",
        "urls": ("https://gitlab.gnome.org/GNOME/glib.git",
                 "https://github.com/GNOME/glib.git"),
        "tag_majors": ("2",),
        "stable": "even-minor",
        "headers": ("glib.h", "glib-object.h", "gmodule.h"),
        "header_dirs": ("glib", "gobject", "gio"),
        "exclude_prefixes": ("glib/glibmm",),
        "docs": (),
    },
    {
        "name": "libarchive",
        "urls": ("https://github.com/libarchive/libarchive.git",),
        "tag_majors": ("3", "v3"),
        "stable": None,
        "headers": ("archive.h", "archive_entry.h", "archive_read_disk.h", "archive_write_disk.h"),
        "docs": (r"^libarchive/[^/]+\.3$",),
    },
)
