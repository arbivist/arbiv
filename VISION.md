# The Arbiv Vision

*What if every copy someone kept for themselves could help preserve something for everyone?*

## The copies are still out there

Imagine that a digital library disappears.

Its servers go offline. Its domain expires. The torrents containing its collections gradually lose their last complete seeders. Years of work assembling, organizing, and preserving millions of files seem to vanish with it.

But did the files disappear?

Some are sitting on the hard drives of former users. Others have been incorporated into different collections, renamed, reorganized, or mirrored by institutions halfway around the world. Someone has a complete copy of one of its smaller archives. Someone else has a handful of books they downloaded fifteen years ago and never deleted.

Perhaps, scattered across thousands of computers, every single byte of that library still exists.

Yet nobody knows where all the pieces are, which copies are identical, or how to bring them back together.

We have become extraordinarily good at copying information and surprisingly bad at making those copies useful to one another.

**Arbiv is an attempt to change that.**

We envision a world in which independently maintained copies of information form a shared foundation for preservation. A world where the disappearance of a website, a torrent, a software project, or even an entire institution need not mean the disappearance of the knowledge it once held.

And it begins with a single file.

## I. A library of your own

Before there is a network, there is something you want to keep.

It might be a collection of books, a lifetime of photographs, a research dataset, an archive of software, or a directory of documents that nobody else in the world cares about.

Arbiv should be useful to you even if you never connect it to the internet.

You should be able to describe your collection in a small, open, independently verifiable manifest, store that manifest alongside your backups, and return decades later to determine whether the files you preserved are still intact.

You should be able to move between computers, operating systems, storage technologies, and archival applications without losing the ability to verify what you have.

If a disk develops errors, authenticated verification data should let you narrow the damage down to individual 16 KiB blocks. If you have another copy, you should be able to repair only what was damaged. If you reorganize your collection, you should still be able to establish whether you have preserved the same contents.

None of this should require an account, a subscription, a running server, or the continued existence of the software that originally created the archive.

A preservation format worthy of the name must be capable of outliving its creators.

## II. Share what you already have

Now imagine that you decide to help preserve a public library.

Today, this often means finding the right torrents, downloading the right metadata, reproducing somebody else's directory layout, and discovering which of your existing files can be made to match which releases.

Even if you already possess most of the collection, making those copies useful can become a project in itself.

We want participation to be much simpler.

Imagine opening an Arbiv client, selecting a few folders you are willing to share, and telling it how much bandwidth and storage you are comfortable contributing.

The client indexes your files locally. With your permission, it consults catalogs and discovery networks to find collections that contain them. It tells you which files are common, which are poorly replicated, and which might be especially valuable to keep available.

Perhaps you discover that a book you downloaded a decade ago belongs to twenty different collections.

Perhaps one of those collections has been waiting years for someone with your copy to come back online.

You should not need to rename that book, move it into twenty directories, or store it twenty times. You should not even need to know much about the collections that reference it.

**One copy, kept in your own library, can help sustain all of them.**

And you remain free to choose what you share, with whom you share it, and how much of your machine you dedicate to preservation.

## III. A thousand ways to organize the same knowledge

There is no single correct way to organize a library.

A historian might arrange books by period. A university might organize them by department. A reader might group them by author, language, or personal interest. An archivist might preserve the original directory structure of a collection exactly as it was found.

All four may be working with the same files.

Their differences should be a source of richness, not a cause of fragmentation.

Arbiv separates the identity of information from the many ways people choose to collect, describe, and organize it. The same file can belong to any number of archives. The same collection of files can be arranged in any number of ways. Each arrangement can have its own identity, metadata, and history.

Someone can rescue a neglected collection, correct its filenames, improve its organization, translate its descriptions, or combine it with material from elsewhere without abandoning the existing pool of compatible file copies.

Someone else can preserve the original release unchanged.

Both efforts can benefit from the same underlying storage and distribution network.

This also means that **curation and preservation need not be performed by the same people**.

A person with little storage but considerable subject knowledge can assemble an excellent catalog. A mirror operator with abundant storage can preserve the files. Thousands of readers can contribute individual copies. Independent communities can maintain competing classifications and descriptions of the same material.

Nobody needs to agree on a universal catalog of human knowledge before they can help preserve it.

## IV. Libraries built from libraries

What works for a personal collection should also work for a library containing millions of books or an institution responsible for petabytes of scientific data.

Collections of that size are rarely the work of a single person. They grow over years, absorb other collections, change custodians, and become too large for any one team to manage comfortably as a single archive.

Arbiv allows archives themselves to become the building blocks of larger archives.

Imagine a network of libraries preserving the newspapers of a country.

Individual towns maintain their own historical collections. Regional archives bring together the collections of their towns. A national library assembles the regional archives into a comprehensive record.

Each institution can manage its own material independently. Each collection remains useful on its own. A regional archive can be incorporated into multiple national, linguistic, or historical collections without being copied into a new monolithic release.

A researcher interested in one town can retrieve its archive without downloading the catalogs or contents of every other town. A national mirror can preserve the entire collection. Another institution can maintain a different arrangement of the same material.

As new newspapers are digitized, successive snapshots can record additions and removals. Previously published snapshots retain their identities, and mirrors following an append-verifiable history can check its continuity from a known earlier state.

Over time, the result is a network of overlapping libraries, maintained by independent custodians and supported by whatever combination of public institutions, private individuals, and dedicated mirrors chooses to preserve them.

And if the national archive were to disappear tomorrow, the regional archives would not cease to exist. If a regional institution closed its doors, the collections of individual towns could still survive. Another group could gather those surviving collections into a new whole, without needing the permission, infrastructure, or continued existence of the organization that previously brought them together.

There is no requirement that the largest collection have a single owner, a single administrator, or even a single complete physical copy in one place.

A great library can be a library of libraries.

### Preserving the map as well as the territory

There is another part of a library worth preserving: the record of what it contained.

A library is more than the sum of its books. It is also an inventory, an arrangement, a history of acquisitions, and the accumulated work of the people who brought those books together.

Losing that record can turn a collection back into a pile of unrelated files, even when every individual file survives.

This is why the manifests of great archives deserve to be copied and preserved in their own right. Someone who could never afford to store a petabyte of material might still be able to preserve the records needed to recognize its surviving pieces and bring them back together.

We can distribute those records far more widely than the collections they describe. We can keep them in libraries, publish them in catalogs, exchange them between institutions, and carry them forward as the original custodians come and go.

**Even when we cannot preserve the entire library, we can help preserve the knowledge of what belonged to it.**

## V. We do not have to start over

Much of the world's most valuable digital material is already being preserved.

It lives in existing BitTorrent swarms, university repositories, public mirrors, private backup collections, hard drives in drawers, and shelves of offline storage media.

The people maintaining those copies have already done the hardest work: finding the material and keeping it alive.

Asking them to abandon their existing infrastructure and download everything again would defeat the purpose.

Arbiv is designed to grow alongside what already exists.

A seeder maintaining a collection of BitTorrent v1 or v2 releases should be able to index the files in place, generate Arbiv manifests, and participate in both networks from the same physical storage.

An institution operating an HTTP mirror should be able to publish Arbiv identities for its existing holdings without replacing its distribution system.

An archivist receiving a shipment of hard drives should be able to verify the recovered material against known manifests and make the surviving files useful to other collections.

A file recovered from an old torrent, an institutional server, a friend's computer, or a box of forgotten discs is equally valuable once its contents have been verified.

We should not have to move all existing knowledge into a new system.

**We should be able to build the new system around the knowledge we already have.**

## VI. A memory that outlives its witnesses

Preserving information is about more than keeping it available. It is also about retaining the ability to establish what was published, what was recorded, and what has changed.

As increasingly convincing synthetic documents, photographs, audio, and video become commonplace, the ability to compare material against independently preserved historical records will become increasingly important.

Consider what we could do with the libraries described above.

Periodically, independent archivists could assemble snapshots of newspaper collections, scientific publications, public records, software repositories, cultural archives, and other bodies of knowledge into larger archival manifests.

Those manifests could themselves be assembled into still larger ones.

Ultimately, a collection spanning billions of files and enormous amounts of physical storage could be represented by a single 32-byte manifest identifier.

Small enough to print in a newspaper.

Small enough to publish in the back of a book, transmit over radio, distribute on paper, or engrave into a piece of metal.

Imagine newspapers around the world regularly printing the fingerprints of independently assembled archival snapshots alongside the date. Imagine libraries exchanging and physically preserving those fingerprints as part of their ordinary archival work.

No single institution would need to be recognized as the authority on history. Different communities could witness different collections. Their records could overlap, reinforce one another, and survive independently.

Decades later, someone encountering a disputed document could compare its bytes against a commitment witnessed in a reliably dated publication.

With the relevant manifests and verification proofs connecting the document to that published fingerprint, they could do so offline, without downloading the rest of the archive, contacting its original publisher, or trusting the continued operation of any particular network.

The original website might be gone. The institution that published the document might no longer exist. The software that assembled the archive might have been forgotten.

The evidence could remain independently verifiable.

A cryptographic commitment cannot tell us whether a newspaper reported the truth, whether a photograph was staged, or whether a government document was honest. It can establish something narrower and immensely valuable: that the material before us matches what was committed to in the historical record.

**We cannot prevent people from rewriting the past. We can make it possible for future generations to compare those rewritings against what we preserved.**

## VII. A quiet layer of the internet

We do not envision Arbiv as a single application, a single network, or a single organization responsible for the world's archives.

We envision it as a small, durable foundation beneath a diverse ecosystem of tools.

A desktop application that quietly helps preserve the books you already own. A command-line verifier running on an air-gapped machine. A search engine that connects bibliographic records to independently maintained archives. A mirror coordinator that identifies material in danger of disappearing. A storage system that keeps a single physical copy of a file while making it available through thousands of collections.

Some applications might be built for casual contributors. Others might manage entire data centers or coordinate the work of institutions across continents.

They need not share a user interface, a discovery network, a database, a funding model, or a philosophy.

What they share is a common language for identifying, verifying, and exchanging information.

This is why Arbiv deliberately leaves so much outside its core specification. Search, discovery, reputation, publication, metadata conventions, storage management, and the policies governing participation are problems that different communities should be free to solve in different ways.

Software will change. Networks will change. Institutions will come and go. Better ways of storing, finding, and distributing information will emerge.

The identities of the things we have already preserved should remain useful through all of it.

If Arbiv succeeds, most people will never need to know what a Merkle Mountain Range is, how their manifests are encoded, or which transport protocol delivered a missing block.

They will simply know that the file they kept is still intact, that their collection can be recovered, and that the copies they choose to share are helping somebody else.

## VIII. Become an arbivist

Remember the library that disappeared?

Imagine that someone finds an old copy of its Arbiv manifest.

Years earlier, someone had decided that even though they could never afford to preserve the library itself, its catalog was worth keeping.

They publish its identifier, and independent catalogs begin matching its contents against the files that surviving participants have chosen to make available.

A university mirror holds several of its largest collections. A private archivist has preserved material that never made it into the university's catalog. Thousands of ordinary readers hold smaller pieces of the library under filenames and directory structures of their own choosing.

Little by little, the collection comes back together.

And somewhere, on an ordinary laptop, there is a single book that nobody else has been able to find.

Its owner never set out to preserve a great library. They downloaded it years ago because they wanted to read it.

They simply kept their copy.

That is the kind of world we want to build.

You do not need a data center to become an arbivist. You do not need to possess an entire collection, operate a public server, or dedicate your life to archival work.

You can preserve a folder. Maintain a catalog. Rescue a dying collection. Write a verifier. Run a mirror. Publish a historical snapshot. Help somebody recover a damaged file.

Or simply keep and share something you believe deserves to survive.

The name **Arbiv** brings together *arbor*, the tree, and *archive*. It describes both the trees of hashes that hold our collections together and the larger garden of knowledge we hope to cultivate.

Some of us will tend entire forests.

Others will keep a single seed.

Both matter.
