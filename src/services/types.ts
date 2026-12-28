export type IMlsKey = {
  /** MLS key associated with a session ID */
  sessionId: string;
  mlsKey: string;
}

export type IWkspStats = {
  /** Readable label for the space */
  label: string;
  /** Data prefix of the space */
  name: string;
  /** Is the current user the owner */
  owner: boolean;
  /** Allow expired retained data only when the history log reports it missing */
  ignore?: boolean;
  /** Workspace is pending initial setup */
  pendingSetup?: boolean;
  /** Local access was revoked; require a fresh invitation to rejoin */
  revoked?: boolean;
  /** Last access time */
  lastAccess?: number;
  /** Stable identifier for this local device/workspace profile */
  deviceId?: string;
  /** Whether this local device is the designated master MLS device */
  isMasterDevice?: boolean;

  /** Pre-shared key */
  psk: string;
  /** Dynamic-shared key */
  dsk: string | null;
  /** DSK request key */
  dskExch?: string;
  /** Invitee already published MLS key package request */
  mlsJoinRequested?: boolean;
  mlsJoinRequestedAt?: number;
  mlsJoinAttempts?: number;
  mlsOwnerBootstrapped?: boolean;
  mlsKeys?: IMlsKey[];
  /** Legacy MLS exporters for opening previously sealed KEKs and inline CKs. */
  mlsKeks?: Record<string, string>;
  /** Workspace KEKs indexed by MLS group ID and epoch. */
  objectKeks?: Record<string, string>;
  /** Previous device awaiting replacement during MLS recovery or rejoin. */
  mlsRecoveryPreviousDeviceId?: string;
  /** Retired MLS identities whose historical KeyPackages must be ignored. */
  mlsReplacedDevices?: string[];
  /** Unpublished MLS replies, keyed by the exact KeyPackage across retries. */
  mlsPendingAdmissions?: Record<string, {
    sessionId: string;
    commit: string;
    welcome: string;
    replaced?: string;
  }>;
  /** Member selected to help recover an owner device into MLS */
  ownerRecoveryHelper?: string;
  /** Time when this owner device requested member-assisted MLS recovery */
  ownerRecoveryRequestedAt?: number;
};

export type IOwnerDeviceRecord = {
  deviceId: string;
  ownerId: string;
  label: string;
  registeredAt: number;
};

export type IChatMessage = {
  /** Unique ID for each message */
  uuid: string;
  /** User who sent the message */
  user: string;
  /** Timestamp when the message was sent */
  ts: number;
  /** Message content */
  message: string;

  /** Cached time string (too expensive) */
  tsStr?: string;
};

export type IChatChannel = {
  /** Channel ID */
  uuid: string;
  /** Channel name */
  name: string;
};

export type IProject = {
  /** Project ID */
  uuid: string;
  /** Project name */
  name: string;
};

export type IProjectFile = {
  /** UUID of file */
  uuid: string;
  /** Full path of file */
  path: string;
  /** Whether the file is a blob */
  is_blob?: boolean;
};

export type AwarenessLocalState = {
  user: {
    name: string;
    color: string;
  };
};

/** The source is a routing hint only. A batch holds the named wrapping inside owner-signed Data. */
export type NamedCK = { session: string; name: string; source?: string; batch?: string };
export type ContentKeyRef = NamedCK | { session: string; wrapped: string };

export type IBlobVersion = {
  /** Absent only on pre-encryption versions. */
  key?: ContentKeyRef;
  /** Name of the NDN object */
  name: string;
  /** Timestamp of version */
  time: number;
  /** Size of the blob */
  size: number;
};

export type IProfile = {
  /* NDN name of the user */
  name: string;
  /* OPTIONAL: Email address of the user */
  email?: string;
  /* OPTIONAL: Whether the user is the owner of the workspace */
  owner?: boolean;
};
