/**
 * Canonical JSDoc entity typedefs mirroring the planned PostgreSQL schema (§6.2 & §15).
 */

/**
 * @typedef {Object} User
 * @property {string} id
 * @property {string} name
 * @property {string} username
 * @property {string} email
 * @property {'ADMIN'|'ANALYST'|'VIEWER'} role
 * @property {string} avatarInitials
 * @property {string} department
 */

/**
 * @typedef {Object} Asset
 * @property {string} id
 * @property {string} hostname
 * @property {'workstation'|'server'|'gateway'|'database'} type
 * @property {number} criticality
 * @property {string} os
 * @property {string} owner
 * @property {string} ip
 * @property {string} department
 * @property {string} status
 */

/**
 * @typedef {Object} IOC
 * @property {string} id
 * @property {string} value
 * @property {string} normalizedValue
 * @property {'ipv4'|'ipv6'|'domain'|'url'|'md5'|'sha1'|'sha256'|'email'} type
 * @property {number} confidence
 * @property {number} riskScore
 * @property {'LOW'|'MEDIUM'|'HIGH'|'CRITICAL'} riskLevel
 * @property {{rep:number,asset:number,corr:number,mal:number,rec:number,mitre:number}} riskBreakdown
 * @property {Array<object>} riskContributors
 * @property {object} riskDiagnostics
 * @property {object} riskInputs
 * @property {string} firstSeen
 * @property {string} lastSeen
 * @property {number} sightingCount
 * @property {string} threatCategory
 * @property {string[]} tags
 * @property {boolean} isPrivate
 * @property {string[]} parentIocIds
 * @property {string[]} normalizationSteps
 * @property {object} metadata
 */

/**
 * @typedef {Object} Event
 * @property {string} id
 * @property {string} eventType
 * @property {string} timestamp
 * @property {'LOW'|'MEDIUM'|'HIGH'|'CRITICAL'} severity
 * @property {string} source
 * @property {string} message
 * @property {string} iocId
 * @property {string} assetId
 * @property {string} userId
 * @property {string} plane
 * @property {number} signalProb
 * @property {object} metadata
 */

/**
 * @typedef {Object} ThreatIntel
 * @property {string} id
 * @property {string} iocId
 * @property {string} provider
 * @property {string} threatType
 * @property {string} malwareFamily
 * @property {string} threatActor
 * @property {string} campaign
 * @property {number} confidence
 * @property {number} reputationScore
 * @property {string} country
 * @property {string} asn
 * @property {string} organization
 * @property {string} tlp
 * @property {boolean} isSynthetic
 * @property {object} rawData
 */

/**
 * @typedef {Object} Evidence
 * @property {string} id
 * @property {string} evidenceId
 * @property {string} incidentId
 * @property {string} filename
 * @property {string} evidenceType
 * @property {string} source
 * @property {string} sha256
 * @property {number} size
 * @property {string} uploadedBy
 * @property {string} collectedAt
 * @property {'VERIFIED'|'INTEGRITY CHECK FAILED'|'PENDING'} integrityStatus
 * @property {Array<{step:string,actor:string,timestamp:string,status:string,notes:string}>} custodyChain
 */

/**
 * @typedef {Object} Technique
 * @property {string} id
 * @property {string} name
 * @property {string} tacticId
 * @property {string} [parentId]
 * @property {string} description
 * @property {string[]} platforms
 * @property {number[]} vector
 * @property {number[]} ruleWeights
 */

/**
 * @typedef {Object} ResponseAction
 * @property {string} id
 * @property {string} incidentId
 * @property {string} type
 * @property {'RECOMMENDED'|'SIMULATED'|'DONE'} status
 * @property {string} description
 * @property {string} createdAt
 */

/**
 * @typedef {Object} Incident
 * @property {string} id
 * @property {string} incidentId
 * @property {string} title
 * @property {string} description
 * @property {'LOW'|'MEDIUM'|'HIGH'|'CRITICAL'} severity
 * @property {'NEW'|'TRIAGED'|'INVESTIGATING'|'CONTAINED'|'ERADICATED'|'RECOVERED'|'CLOSED'} status
 * @property {number} priority
 * @property {string} assignedTo
 * @property {string} createdAt
 * @property {string} updatedAt
 * @property {number} riskScore
 * @property {string[]} iocIds
 * @property {string[]} assetIds
 * @property {string[]} userIds
 * @property {string[]} eventIds
 * @property {string[]} techniqueIds
 * @property {string[]} evidenceIds
 * @property {ResponseAction[]} responseActions
 * @property {Array<{id:string,authorId:string,authorName:string,text:string,createdAt:string}>} notes
 * @property {Array<{id:string,timestamp:string,actor:string,action:string,detail:string,eventId?:string,iocId?:string,assetId?:string,techniqueId?:string}>} timeline
 * @property {Array<{id:string,stage:string,label:string,completed:boolean}>} playbookSteps
 * @property {Array<{plane:string,prob:number}>} signals
 */

/**
 * @typedef {Object} AuditLogEntry
 * @property {string} id
 * @property {string} actorId
 * @property {string} actorName
 * @property {string} action
 * @property {string} targetId
 * @property {string} timestamp
 * @property {string} detail
 */

export {};
