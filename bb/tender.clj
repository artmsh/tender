(ns tender
  "libtender from Babashka through babashka.ffi: the same shape vitrine's
  own client had, connect / root / lookup / list-dir / read-file / close!,
  with the work done in Zig. Set TENDER_LIB to the dylib, or build this
  repo (zig build) and run from it."
  (:require [babashka.ffi :as ffi]
            [clojure.string :as str]))

(def ^:private lib
  (delay (ffi/load-library
          (or (System/getenv "TENDER_LIB")
              (first (filter #(.exists (java.io.File. ^String %))
                             ["zig-out/lib/libtender.dylib" "zig-out/lib/libtender.so"
                              (str (System/getProperty "user.home") "/projects/tender/zig-out/lib/libtender.dylib")
                              (str (System/getProperty "user.home") "/projects/tender/zig-out/lib/libtender.so")]))
              (throw (ex-info "libtender not found: zig build in ~/projects/tender, or set TENDER_LIB" {}))))))

(ffi/defcfn ^:private c-connect       {:library lib} "tender_connect"        [:string :uint16 :string :uint32 :int :int] :pointer)
(ffi/defcfn ^:private c-connect-as    {:library lib} "tender_connect_as"     [:string :uint16 :string :string :uint32 :int :int] :pointer)
(ffi/defcfn ^:private c-connect-error {:library lib} "tender_connect_error"  [] :string)
(ffi/defcfn ^:private c-identity      {:library lib} "tender_identity"       [:pointer] :string)
(ffi/defcfn ^:private c-close         {:library lib} "tender_close"          [:pointer] :void)
(ffi/defcfn ^:private c-root          {:library lib} "tender_root"           [:pointer :pointer] :int)
(ffi/defcfn ^:private c-lookup        {:library lib} "tender_lookup"         [:pointer :pointer :string :pointer] :int)
(ffi/defcfn ^:private c-listdir       {:library lib} "tender_listdir"        [:pointer :pointer :pointer :pointer] :int)
(ffi/defcfn ^:private c-listmany      {:library lib} "tender_listmany"        [:pointer :pointer :uint32 :pointer :pointer :pointer] :int)
(ffi/defcfn ^:private c-free-entries  {:library lib} "tender_free_entries"   [:pointer :uint32] :void)
(ffi/defcfn ^:private c-entry-name    {:library lib} "tender_entry_name"     [:pointer :uint32] :string)
(ffi/defcfn ^:private c-entry-kind    {:library lib} "tender_entry_kind"     [:pointer :uint32] :uint32)
(ffi/defcfn ^:private c-entry-size    {:library lib} "tender_entry_size"     [:pointer :uint32] :uint64)
(ffi/defcfn ^:private c-entry-mtime   {:library lib} "tender_entry_mtime_ms" [:pointer :uint32] :int64)
(ffi/defcfn ^:private c-entry-fileid  {:library lib} "tender_entry_fileid"   [:pointer :uint32] :uint64)
(ffi/defcfn ^:private c-entry-error   {:library lib} "tender_entry_error"    [:pointer :uint32] :uint32)
(ffi/defcfn ^:private c-entry-fh      {:library lib} "tender_entry_fh"       [:pointer :uint32 :pointer] :void)
(ffi/defcfn ^:private c-read          {:library lib} "tender_read"           [:pointer :pointer :string :int64 :pointer :pointer] :int)
(ffi/defcfn ^:private c-read-path     {:library lib} "tender_read_path"      [:pointer :string :pointer :pointer] :int)
(ffi/defcfn ^:private c-free          {:library lib} "tender_free"           [:pointer :uint64] :void)
(ffi/defcfn ^:private c-last-status   {:library lib} "tender_last_status"    [:pointer] :uint32)
(ffi/defcfn ^:private c-status-name   {:library lib} "tender_status_name"    [:uint32] :string)
(ffi/defcfn ^:private c-slots         {:library lib} "tender_slots"          [:pointer] :uint32)
(ffi/defcfn ^:private c-max-response  {:library lib} "tender_max_response"   [:pointer] :uint32)
(ffi/defcfn ^:private c-lease         {:library lib} "tender_lease"          [:pointer] :uint32)
(ffi/defcfn version                   {:library lib} "tender_version"        [] :string)

(def ^:private fh-bytes 132) ; tender_fh: 128 bytes and a u32 length

(defn- fh->map [p]
  (let [n (ffi/read p :uint32 128)]
    {:fh (ffi/read-array p :byte n)}))

(defn- map->fh
  "A tender_fh in native memory, in arena, from {:fh bytes}."
  [arena {:keys [^bytes fh]}]
  (let [p (ffi/alloc arena fh-bytes)]
    (ffi/write-array p :byte fh)
    (ffi/write p :uint32 (alength fh) 128)
    p))

(defn- fail [conn what rc]
  (let [status (c-last-status (:ptr conn))]
    (throw (ex-info (str what " -> " (case (long rc)
                                       -2 "noent"
                                       -3 "connection lost"
                                       -4 "out of memory or bad argument"
                                       -5 "session lost"
                                       -6 (str "no answer in " (:timeout conn) " ms")
                                       (c-status-name status)))
                    {:rc rc :nfs status}))))

(defn url? [s] (and (string? s) (str/starts-with? s "nfs://")))

(defn- parse [url default-port]
  (let [[_ host port path] (or (re-matches #"nfs://([^:/]+)(?::(\d+))?(?:/(.*))?" url)
                               (throw (ex-info (str url " is not nfs://host[:port]/path") {})))]
    {:host host :port (if port (parse-long port) default-port) :path (or path "")}))

(defn connect
  "A session with the server at nfs://host[:port]/. Options: :timeout ms
  (10000; 0 waits forever; it bounds the TCP connect too), :owner
  (\"tender\", the tag the server logs and the first part of the
  identity), :identity (a fixed EXCHANGE_ID identity, sent as it is; two
  live connections with one end each other's sessions. Without it the
  identity is owner/host id/slot, a slot no other live connection of the
  owner on this machine holds and that a run after one ended without
  close! takes back, so connections may share an owner and a restarted
  pool replaces its own records on the server; TENDER_LOCK_DIR names the
  directory of the slot locks), :keep-alive? (false), :auth-sys? (false:
  AUTH_NONE), :port default when the URL has none (2049). The map it
  returns carries the :identity sent."
  ([url] (connect url {}))
  ([url {:keys [timeout owner identity keep-alive? auth-sys? port] :or {timeout 10000 owner "tender" keep-alive? false auth-sys? false port 2049}}]
   (when-not (or (nil? identity) (string? identity))
     ;; libtender has no entry for a drawn identity, and anything but a string would reach C as garbage.
     (throw (ex-info (str ":identity is a fixed identity, a string; without it the identity is automatic, got " (pr-str identity))
                     {:identity identity})))
   (let [{:keys [host] p :port path :path} (parse url port)
         ka  (if keep-alive? 1 0)
         sys (if auth-sys? 1 0)
         ptr (if identity
               (c-connect-as host p owner identity timeout ka sys)
               (c-connect host p owner timeout ka sys))]
     (when (ffi/null? ptr)
       (throw (java.io.IOException. (str url ": " (c-connect-error)))))
     {:ptr ptr :url url :host (str host ":" p) :path path :timeout timeout :identity (c-identity ptr)
      :slots (c-slots ptr) :max-response (c-max-response ptr) :lease (c-lease ptr)})))

(defn close! [conn] (c-close (:ptr conn)))

(defn root
  "The export root's handle, {:fh bytes}."
  [conn]
  (with-open [arena (ffi/confined-arena)]
    (let [out (ffi/alloc arena fh-bytes)
          rc  (c-root (:ptr conn) out)]
      (when-not (zero? rc) (fail conn "PUTROOTFH" rc))
      (fh->map out))))

(defn lookup
  "The handle of path below base (nil = root)."
  [conn base path]
  (with-open [arena (ffi/confined-arena)]
    (let [out (ffi/alloc arena fh-bytes)
          rc  (c-lookup (:ptr conn) (if base (map->fh arena base) ffi/null) path out)]
      (when-not (zero? rc) (fail conn (str "LOOKUP " path) rc))
      (fh->map out))))

(def ^:private kinds {1 :file 2 :dir 5 :link})

(defn- entries->maps
  "The n tender_entry records at entries, as maps. Frees them."
  [entries n arena]
  (let [fhp (ffi/alloc arena fh-bytes)]
    (try
      (vec (for [i (range n)]
             (do (c-entry-fh entries i fhp)
                 (let [k (c-entry-kind entries i)]
                   {:name   (c-entry-name entries i)
                    :type   (kinds k k)
                    :size   (c-entry-size entries i)
                    :mtime  (c-entry-mtime entries i)
                    :fileid (c-entry-fileid entries i)
                    :error  (c-entry-error entries i)
                    :fh     (:fh (fh->map fhp))}))))
      (finally (c-free-entries entries n)))))

(defn list-dir
  "Every entry of the directory handle, as maps with :name, :type (:file,
  :dir, :link or the nfs_ftype4 number), :size, :mtime (ms), :fileid, :fh and
  :error (rdattr_error, 0 when the server described the entry)."
  [conn dir]
  (with-open [arena (ffi/confined-arena)]
    (let [pp    (ffi/alloc arena :pointer)
          pn    (ffi/alloc arena :uint32)
          rc    (c-listdir (:ptr conn) (map->fh arena dir) pp pn)]
      (when-not (zero? rc) (fail conn "READDIR" rc))
      (entries->maps (ffi/read pp :pointer) (ffi/read pn :uint32) arena))))

(defn list-dirs
  "The entries of several directory handles, every READDIR in flight at once
  across the session's slots. Returns a vector the length of dirs: the
  entries of each, or an ExceptionInfo for a directory that could not be
  listed. That is one the server refused, or every directory of a batch that
  failed as a whole, such as one the server stopped answering (:rc -6)."
  [conn dirs]
  (if (empty? dirs)
    []
    (with-open [arena (ffi/confined-arena)]
      (let [n     (count dirs)
            fhs   (ffi/alloc arena (* n fh-bytes))
            outs  (ffi/alloc arena (* n 8))
            cnts  (ffi/alloc arena (* n 4))
            codes (ffi/alloc arena (* n 4))]
        (doseq [[i {:keys [^bytes fh]}] (map-indexed vector dirs)]
          (ffi/write-array fhs :byte fh (* i fh-bytes))
          (ffi/write fhs :uint32 (alength fh) (+ (* i fh-bytes) 128)))
        (c-listmany (:ptr conn) fhs n outs cnts codes)
        (vec (for [i (range n)]
               (let [rc (ffi/read codes :int (* i 4))]
                 (if (zero? rc)
                   (entries->maps (ffi/read outs :pointer (* i 8)) (ffi/read cnts :uint32 (* i 4)) arena)
                   (try (fail conn "READDIR" rc) (catch clojure.lang.ExceptionInfo e e))))))))))

(defn- take-bytes [conn what rc pp pl]
  (case (long rc)
    0  (let [p (ffi/read pp :pointer) n (ffi/read pl :uint64)]
         (try (ffi/read-array (ffi/reinterpret p n) :byte n)
              (finally (c-free p n))))
    -2 nil
    (fail conn what rc)))

(defn read-file
  "The whole file as bytes, or nil if there is no such file. Either a path
  below the root, or a directory handle and a name with an optional size."
  ([conn path]
   (with-open [arena (ffi/confined-arena)]
     (let [pp (ffi/alloc arena :pointer) pl (ffi/alloc arena :uint64)]
       (take-bytes conn path (c-read-path (:ptr conn) path pp pl) pp pl))))
  ([conn dir name] (read-file conn dir name nil))
  ([conn dir name size]
   (with-open [arena (ffi/confined-arena)]
     (let [pp (ffi/alloc arena :pointer) pl (ffi/alloc arena :uint64)]
       (take-bytes conn name (c-read (:ptr conn) (map->fh arena dir) name (or size -1) pp pl) pp pl)))))

(defn walk
  "Every regular file below dir, level by level with every directory of a
  level listed in one batch, as {:path :size :mtime :fh}. Names starting
  with a dot are skipped, files and directories alike. Directories that
  could not be listed, refused or in a level the server stopped answering,
  are reported under :unread in the metadata as [path message]."
  ([conn] (walk conn (root conn) ""))
  ([conn dir prefix]
   (loop [dirs [[prefix dir]] files [] unread []]
     (if (empty? dirs)
       (with-meta files {:unread unread})
       (let [listings (map vector (map first dirs) (list-dirs conn (map second dirs)))
             next     (for [[path listing] listings
                            :when (not (instance? Throwable listing))
                            {:keys [name type fh error]} listing
                            :when (and (= :dir type) (zero? error) (not (str/starts-with? name ".")))]
                        [(if (str/blank? path) name (str path "/" name)) {:fh fh}])
             found    (for [[path listing] listings
                            :when (not (instance? Throwable listing))
                            {:keys [name type size mtime fh error]} listing
                            :when (and (= :file type) (zero? error) (not (str/starts-with? name ".")))]
                        {:path (if (str/blank? path) name (str path "/" name)) :size size :mtime mtime :fh fh})
             bad      (for [[path listing] listings :when (instance? Throwable listing)] [path (ex-message listing)])]
         (recur (vec next) (into files found) (into unread bad)))))))
